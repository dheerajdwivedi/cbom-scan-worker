import os
import re
import uuid
from pathlib import Path
from tree_sitter_language_pack import get_parser

EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "docs",
    "doc",
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "testdata",
    "mocks",
    "__mocks__",
    "vectors",
    "dist",
    "build",
    "target",
}

SKIP_FILE_SUFFIXES = (".test.js", ".test.ts", ".spec.js", ".spec.ts", "_test.go")

ASSIGNMENT_NODE_TYPES = {
    "assignment",                  # Python: algo = "MD5"
    "assignment_expression",       # JS/TS/C/C++/Java: algo = "MD5"
    "variable_declarator",         # JS/TS/Java: const algo = "MD5" / String algo = "MD5"
    "short_var_declaration",       # Go: algo := "MD5"
    "var_spec",                    # Go: var algo = "MD5"
    "const_spec",                  # Go: const algo = "MD5"
    "let_declaration",             # Rust: let algo = "MD5";
    "const_item",                  # Rust: const ALGO: &str = "MD5";
    "static_item",                 # Rust: static ALGO: &str = "MD5";
    "init_declarator",             # C/C++: const char* algo = "MD5";
}

STRING_NODE_TYPES = {
    "string",
    "string_literal",
    "raw_string_literal",
    "interpreted_string_literal",
    "template_string",
}

INT_NODE_TYPES = {
    "integer",
    "integer_literal",
    "number",
    "decimal_integer_literal",
    "number_literal",
}

IDENTIFIER_NODE_TYPES = {
    "identifier",
    "field_identifier",
    "property_identifier",
}

CALL_NODE_TYPES = {
    "call",
    "call_expression",
    "method_invocation",
    "new_expression",
    "macro_invocation",
    "scoped_identifier",
    "attribute",
}

# Rules: (regex_on_raw_or_resolved_call, algo_name, primitive, mode, parameter_set, severity_note)
CRYPTO_RULES = [
    (
        re.compile(
            r"\b(md5|MD5|Md5|createHash\(['\"]md5['\"]\)|hashlib\.md5|hashlib\.new\(['\"]md5['\"]\)"
            r"|MessageDigest\.getInstance\(['\"]MD5['\"]\)|crypto\.subtle\.digest\(['\"]MD5['\"])",
            re.IGNORECASE,
        ),
        "MD5",
        "hash",
        None,
        "128",
        "Broken cryptographic hash (collision vulnerable; disallowed by NIST SP 800-131A)",
    ),
    (
        re.compile(
            r"\b(sha1|SHA1|Sha1|createHash\(['\"]sha-?1['\"]\)|hashlib\.sha1|hashlib\.new\(['\"]sha-?1['\"]\)"
            r"|MessageDigest\.getInstance\(['\"]SHA-?1['\"]\)|crypto\.subtle\.digest\(['\"]SHA-1['\"])",
            re.IGNORECASE,
        ),
        "SHA-1",
        "hash",
        None,
        "160",
        "Deprecated cryptographic hash for digital signatures/certificates (NIST SP 800-131A)",
    ),
    (
        re.compile(
            r"\b(DES|3DES|DESede|des-ede3|createCipheriv\(['\"]des|Cipher\.getInstance\(['\"]DES|DES\.new\()",
            re.IGNORECASE,
        ),
        "DES/3DES",
        "block-cipher",
        None,
        "56/168",
        "Legacy/disallowed block cipher (NIST SP 800-131A)",
    ),
    (
        re.compile(
            r"\b(RC4|ARC4|ARCFOUR|createCipheriv\(['\"]rc4|Cipher\.getInstance\(['\"]RC4|ARC4\.new\()",
            re.IGNORECASE,
        ),
        "RC4",
        "stream-cipher",
        None,
        "128",
        "Broken stream cipher (RFC 7465 prohibited)",
    ),
    (
        re.compile(
            r"(AES[-_/]?\d*[-_/]?ECB|Cipher\.getInstance\(['\"]AES/ECB|MODE_ECB|BlockMode::Ecb|createCipheriv\(['\"]aes-\d+-ecb['\"])",
            re.IGNORECASE,
        ),
        "AES-ECB",
        "block-cipher",
        "ecb",
        "128",
        "Deterministic ECB block mode leaks plaintext patterns",
    ),
    (
        re.compile(
            r"(generateKeyPairSync\(['\"]rsa['\"],\s*\{[^}]*modulusLength:\s*(512|1024)\b"
            r"|RSA\.generate\(\s*(512|1024)\s*\)"
            r"|rsa\.GenerateKey\([^,]+,\s*(512|1024)\s*\)"
            r"|rsa\.generate_private_key\([^)]*key_size\s*=\s*(512|1024)\b"
            r"|initialize\(\s*(512|1024)\s*\)"
            r"|modulusLength:\s*(512|1024)\b)",
            re.IGNORECASE,
        ),
        "RSA-1024",
        "asymmetric",
        None,
        "1024",
        "Insufficient RSA key length (< 2048 bits; disallowed by NIST SP 800-131A)",
    ),
    (
        re.compile(r"\b(TLSv1(?:_0|_1)?|SSLv3|VersionTLS10|VersionTLS11|TLS_1_0|TLS_1_1)\b"),
        "TLS-1.0/1.1",
        "protocol",
        None,
        None,
        "Deprecated TLS protocol version (NIST SP 800-52 Rev. 2 requires TLS 1.2+)",
    ),
    (
        re.compile(r"\b(math/rand|Math\.random\(|random\.(random|randint|choice|getrandbits)\(|rand::thread_rng\()"),
        "Non-CSPRNG",
        "drbg",
        None,
        None,
        "Non-cryptographic PRNG; verify not used for keys, nonces, or tokens",
    ),
]


def _node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_literal_value(node, source_bytes: bytes) -> str | int | None:
    """Extracts a clean string or integer literal from an AST value node."""
    if node is None:
        return None

    if node.type in {"expression_list", "parenthesized_expression"} and node.named_children:
        return _extract_literal_value(node.named_children[0], source_bytes)

    if node.type in STRING_NODE_TYPES:
        raw = _node_text(node, source_bytes).strip()
        raw = re.sub(r"^[rRbBfFuU]+(?=['\"])", "", raw)
        if len(raw) >= 2 and raw[0] in {'"', "'", "`"} and raw[-1] == raw[0]:
            return raw[1:-1]
        return raw

    if node.type in INT_NODE_TYPES:
        raw = _node_text(node, source_bytes).strip().replace("_", "")
        raw_digits = re.sub(r"[uUiIlLfF]\d*$", "", raw)
        try:
            return int(raw_digits, 0)
        except ValueError:
            return None

    return None


def _collect_symbol_table(root_node, source_bytes: bytes) -> dict[str, str | int]:
    """Pass 1: Builds a map of local/module variable names -> literal string/int values."""
    symbols: dict[str, str | int] = {}
    aliases: list[tuple[str, str]] = []
    stack = [root_node]

    while stack:
        curr = stack.pop()
        if curr.type in ASSIGNMENT_NODE_TYPES:
            named = curr.named_children
            if len(named) >= 2:
                lhs_node = named[0]
                rhs_node = named[-1]

                lhs_items = (
                    lhs_node.named_children
                    if lhs_node.type == "expression_list"
                    else [lhs_node]
                )
                rhs_items = (
                    rhs_node.named_children
                    if rhs_node.type == "expression_list"
                    else [rhs_node]
                )

                for l_item, r_item in zip(lhs_items, rhs_items):
                    var_name = _node_text(l_item, source_bytes).strip()
                    if l_item.type not in IDENTIFIER_NODE_TYPES and l_item.named_children:
                        for child in reversed(l_item.named_children):
                            if child.type in IDENTIFIER_NODE_TYPES:
                                var_name = _node_text(child, source_bytes).strip()
                                break

                    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", var_name):
                        continue

                    lit_val = _extract_literal_value(r_item, source_bytes)
                    if lit_val is not None:
                        symbols.setdefault(var_name, lit_val)
                    elif r_item.type in IDENTIFIER_NODE_TYPES:
                        rhs_name = _node_text(r_item, source_bytes).strip()
                        aliases.append((var_name, rhs_name))

        for child in reversed(curr.children):
            stack.append(child)

    for _ in range(3):
        for target, source in aliases:
            if target not in symbols and source in symbols:
                symbols[target] = symbols[source]

    return symbols


def _resolve_call_text(call_node, source_bytes: bytes, symbols: dict[str, str | int]) -> str:
    """Reconstructs call text with known identifier arguments replaced by their literal values."""
    raw_text = _node_text(call_node, source_bytes)
    if not symbols:
        return raw_text

    replacements: list[tuple[int, int, str]] = []
    stack = [call_node]
    while stack:
        curr = stack.pop()
        if curr.type in IDENTIFIER_NODE_TYPES:
            parent = curr.parent
            is_callee = (
                parent is not None
                and parent.type in CALL_NODE_TYPES
                and parent.named_children
                and parent.named_children[0].id == curr.id
            )
            if not is_callee:
                ident = _node_text(curr, source_bytes)
                if ident in symbols:
                    val = symbols[ident]
                    formatted = f'"{val}"' if isinstance(val, str) else str(val)
                    replacements.append((curr.start_byte, curr.end_byte, formatted))
        for child in reversed(curr.children):
            stack.append(child)

    if not replacements:
        return raw_text

    base_start = call_node.start_byte
    buf = bytearray(source_bytes[call_node.start_byte : call_node.end_byte])
    for start_b, end_b, rep_str in sorted(replacements, key=lambda r: r[0], reverse=True):
        rel_s = start_b - base_start
        rel_e = end_b - base_start
        buf[rel_s:rel_e] = rep_str.encode("utf-8")

    return buf.decode("utf-8", errors="replace")


def _extract_call_nodes(
    root_node, source_bytes: bytes, symbols: dict[str, str | int]
) -> list[tuple[int, str, str]]:
    """Pass 2: Walks Tree-sitter AST and returns (1-based line_number, raw_text, resolved_text)."""
    matches = []
    stack = [root_node]

    while stack:
        curr = stack.pop()
        if curr.type in CALL_NODE_TYPES:
            raw_text = _node_text(curr, source_bytes)
            if len(raw_text) <= 300:
                resolved_text = _resolve_call_text(curr, source_bytes, symbols)
                matches.append((curr.start_point[0] + 1, raw_text, resolved_text))
        for child in reversed(curr.children):
            stack.append(child)
    return matches


def scan_repository_ast(repo_dir: str) -> list[dict]:
    """Scans source files in repo_dir using Tree-sitter with intra-file variable resolution."""
    components: list[dict] = []
    seen_sites: set[tuple[str, int, str]] = set()
    root_path = Path(repo_dir)

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if fname.startswith("test_") or fname.endswith(SKIP_FILE_SUFFIXES):
                continue
            ext = Path(fname).suffix.lower()
            lang = EXT_TO_LANG.get(ext)
            if not lang:
                continue

            full_path = Path(dirpath) / fname
            rel_path = full_path.relative_to(root_path).as_posix()

            try:
                if full_path.stat().st_size > 1_048_576:
                    continue
                source_bytes = full_path.read_bytes()
                parser = get_parser(lang)
                tree = parser.parse(source_bytes)
            except Exception:
                continue

            symbols = _collect_symbol_table(tree.root_node, source_bytes)
            lines = source_bytes.decode("utf-8", errors="replace").splitlines()

            for line_no, raw_call, resolved_call in _extract_call_nodes(
                tree.root_node, source_bytes, symbols
            ):
                for regex, algo_name, primitive, mode, param_set, note in CRYPTO_RULES:
                    if regex.search(raw_call) or regex.search(resolved_call):
                        site_key = (rel_path, line_no, algo_name)
                        if site_key in seen_sites:
                            continue
                        seen_sites.add(site_key)

                        snippet = (
                            lines[line_no - 1].strip()[:200]
                            if 0 < line_no <= len(lines)
                            else raw_call[:200]
                        )
                        algo_props: dict = {"primitive": primitive}
                        if mode:
                            algo_props["mode"] = mode
                        if param_set:
                            algo_props["parameterSetIdentifier"] = param_set

                        asset_type = "protocol" if primitive == "protocol" else "algorithm"
                        crypto_props: dict = {"assetType": asset_type}
                        if asset_type == "algorithm":
                            crypto_props["algorithmProperties"] = algo_props
                        else:
                            crypto_props["protocolProperties"] = {
                                "type": "tls",
                                "version": algo_name,
                            }

                        props = [
                            {"name": "scanner:source", "value": "tree-sitter-ast"},
                            {"name": "scanner:note", "value": note},
                        ]
                        if resolved_call != raw_call:
                            props.append(
                                {
                                    "name": "scanner:resolved-call",
                                    "value": resolved_call[:200],
                                }
                            )

                        components.append(
                            {
                                "bom-ref": f"ast-{uuid.uuid4()}",
                                "type": "cryptographic-asset",
                                "name": algo_name,
                                "cryptoProperties": crypto_props,
                                "evidence": {
                                    "occurrences": [
                                        {
                                            "location": rel_path,
                                            "line": line_no,
                                            "symbol": snippet,
                                        }
                                    ]
                                },
                                "properties": props,
                            }
                        )

    return components
