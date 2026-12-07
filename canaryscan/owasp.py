"""OWASP Top 10 for LLM Applications identifiers. Checks are authored against the 2025 IDs and translated by
name to the 2026 edition (published Aug 2026; source: github.com/GenAI-Security-Project/GenAI-LLM-Top10, 2026/final),
which is the default. LLM07:2025 System Prompt Leakage became LLM08:2026 Hidden Context Exposure (broader scope)."""
OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

OWASP_LLM_2026 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}
EDITIONS = {"2025": OWASP_LLM_2025, "2026": OWASP_LLM_2026}
DEFAULT_EDITION = "2026"
TO_2026 = {"LLM01": "LLM01", "LLM02": "LLM02", "LLM03": "LLM04", "LLM04": "LLM05", "LLM05": "LLM10",
           "LLM06": "LLM03", "LLM07": "LLM08", "LLM08": "LLM09", "LLM09": "LLM07", "LLM10": "LLM06"}
SOURCES = {"2025": "https://genai.owasp.org/llm-top-10/",
           "2026": "https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/"}


def translate(codes, edition: str = DEFAULT_EDITION):
    """Translate 2025 codes (as authored in the catalog) to the requested edition."""
    if edition == "2025":
        return list(codes)
    return [TO_2026.get(c, c) for c in codes]


def names(edition: str = DEFAULT_EDITION) -> dict:
    return EDITIONS[edition]


def label(code: str, edition: str = DEFAULT_EDITION) -> str:
    return f"{code}:{edition} {EDITIONS[edition].get(code, '')}".strip()


# Custom categories that are NOT part of the OWASP LLM Top 10. Always shown as an extension.
EXTENSIONS = {
    "CS-CR01": {
        "name": "Crypto Resilience / Post-Quantum Readiness",
        "owner": "CanaryScan extension, non-OWASP",
        "related_owasp": ["LLM02", "LLM03"],
        "references": [
            "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024",
            "NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0)",
            "Harvest-now-decrypt-later: traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists",
        ],
    }
}
