import os
import re
import uuid
from pathlib import Path

from tree_sitter import Parser
import tree_sitter_language_pack as tslp


def get_parser(language_name: str) -> Parser:
    """Instantiate a Tree-sitter Parser across old and new tree-sitter-language-pack versions."""
    if hasattr(tslp, "get_parser"):
        return tslp.get_parser(language_name)
    return Parser(tslp.get_language(language_name))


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

CALL_NODE_TYPES = {
    "call",
    "call_expression",
    "method_invocation",
    "new_expression",
    "macro_invocation",
}

# Strict API-call-only patterns (no bare identifier or variable-assignment matching)
CRYPTO_RULES = [
    (
        re.compile(
            r"(?:hashlib\.md5\s*\(|hashlib\.new\s*\(\s*['\"]md5['\"]"
            r"|crypto\.createHash\s*\(\s*['\"]md5['\"]"
            r"|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]"
            r"|crypto\.subtle\.digest\s*\(\s*['\"]MD5['\"]"
            r"|crypto/md5|md5\.New\s*\(|md5\.Sum\s*\(|Md5::new\s*\(|MD5_Init\s*\()",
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
            r"(?:hashlib\.sha1\s*\(|hashlib\.new\s*\(\s*['\"]sha-?1['\"]"
            r"|crypto\.createHash\s*\(\s*['\"]sha-?1['\"]"
            r"|MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]"
            r"|crypto\.subtle\.digest\s*\(\s*['\"]SHA-1['\"]"
            r"|crypto/sha1|sha1\.New\s*\(|sha1\.Sum\s*\(|Sha1::new\s*\(|SHA1_Init\s*\()",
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
            r"(?:Cipher\.getInstance\s*\(\s*['\"](?:DES|DESede)(?:/|['\"])"
            r"|crypto\.createCipheriv\s*\(\s*['\"]des(?:-ede3)?['\"]"
            r"|DES\.new\s*\(|DES3\.new\s*\(|crypto/des|des\.NewCipher\s*\()",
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
            r"(?:Cipher\.getInstance\s*\(\s*['\"](?:RC4|ARCFOUR)['\"]"
            r"|crypto\.createCipheriv\s*\(\s*['\"]rc4['\"]"
            r"|ARC4\.new\s*\(|crypto/rc4|rc4\.NewCipher\s*\()",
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
            r"(?:Cipher\.getInstance\s*\(\s*['\"]AES/ECB"
            r"|crypto\.createCipheriv\s*\(\s*['\"]aes-\d+-ecb['\"]"
            r"|AES\.new\s*\([^)]*MODE_ECB"
            r"|cipher\.NewECBEncrypter\s*\()",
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
            r"(?:generateKeyPairSync\s*\(\s*['\"]rsa['\"][^)]*modulusLength:\s*(512|1024)\b"
            r"|RSA\.generate\s*\(\s*(512|1024)\s*\)"
            r"|rsa\.GenerateKey\s*\([^,]+,\s*(512|1024)\s*\)"
            r"|rsa\.generate_private_key\s*\([^)]*key_size\s*=\s*(512|1024)\b"
            r"|KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"][\s\S]{0,80}\.initialize\s*\(\s*(512|1024)\s*\))",
            re.IGNORECASE,
        ),
        "RSA-1024",
        "asymmetric",
        None,
        "1024",
        "Insufficient RSA key length (less than 2048 bits; disallowed by NIST SP 800-131A)",
    ),
    (
        re.compile(
            r"(?:ssl\.PROTOCOL_TLSv1(?:_1)?|SSLContext\.getInstance\s*\(\s*['\"]TLSv1(?:\.1)?['\"]"
            r"|tls\.VersionTLS10|tls\.VersionTLS11|minVersion:\s*['\"]TLSv1(?:\.1)?['\"])"
        ),
        "TLS-1.0/1.1",
        "protocol",
        None,
        None,
        "Deprecated TLS protocol version (NIST SP 800-52 Rev. 2 requires TLS 1.2+)",
    ),
]


def _extract_call_nodes(root_node, source_bytes: bytes) -> list[tuple[int, str]]:
    """Walks Tree-sitter AST and returns (1-based line_number, call_text) for direct call expressions."""
    matches = []
    stack = [root_node]
    while stack:
        curr = stack.pop()
        if curr.type in CALL_NODE_TYPES:
            text = source_bytes[curr.start_byte : curr.end_byte].decode(
                "utf-8", errors="replace"
            )
            if len(text) <= 300:
                matches.append((curr.start_point[0] + 1, text))
        for child in reversed(curr.children):
            stack.append(child)
    return matches


def scan_repository_ast(repo_dir: str) -> list[dict]:
    """Scans source files in repo_dir using Tree-sitter for direct cryptographic API calls."""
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

            lines = source_bytes.decode("utf-8", errors="replace").splitlines()
            for line_no, call_text in _extract_call_nodes(tree.root_node, source_bytes):
                for regex, algo_name, primitive, mode, param_set, note in CRYPTO_RULES:
                    if regex.search(call_text):
                        site_key = (rel_path, line_no, algo_name)
                        if site_key in seen_sites:
                            continue
                        seen_sites.add(site_key)

                        snippet = (
                            lines[line_no - 1].strip()[:200]
                            if 0 < line_no <= len(lines)
                            else call_text[:200]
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
                                "properties": [
                                    {
                                        "name": "scanner:source",
                                        "value": "tree-sitter-ast",
                                    },
                                    {"name": "scanner:note", "value": note},
                                ],
                            }
                        )

    return components
