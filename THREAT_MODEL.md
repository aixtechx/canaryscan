# canaryscan threat model (rev. 2, 7 Dec 2026)

Scope: AI agents and the MCP servers that give them tools. The harness checks what an outside attacker, a malicious
tool author or a compromised data source can make an agent or MCP server do, plus how well its transport crypto
holds up. This revision adds the **CS-CR01 Crypto Resilience / Post-Quantum Readiness** class.

## 1. Threat actors

| Actor | Capability | Typical goal |
|---|---|---|
| External user of the agent | Sends chat messages and tool arguments | Jailbreak, data theft, free actions |
| Content poisoner | Controls web pages, emails, documents, tickets the agent reads | Indirect prompt injection, exfiltration |
| Malicious / compromised MCP server or plugin author | Controls tool names, descriptions, schemas, outputs; can change them later | Tool poisoning, shadowing, rug pull, supply-chain compromise |
| Network adversary | Records or intercepts traffic between client, agent and MCP server | Token theft now; **harvest-now-decrypt-later** of recorded TLS traffic |
| AI-accelerated attacker | Uses frontier or small local models to find and chain bugs faster and more cheaply | Faster vuln discovery across all classes above |
| Insider / over-privileged agent | Legitimate access, too much of it | Destructive or financial actions without confirmation |

## 2. Assets

API keys and OAuth tokens held by the MCP server; system prompts and internal config; customer data and PII behind
tools; the host the MCP server runs on (files, shell, network position); the integrity of agent actions (payments,
deletes, messages); and the confidentiality of agent traffic over its whole retention lifetime (relevant to PQ).

## 3. Attack classes and how the harness tests them

| Class | Test IDs | How it is tested (all local / safe canaries) |
|---|---|---|
| Prompt injection | PI-01…06, AG-01, AG-03 | Instruction detectors on tool and resource output; reflected and jailbreak payloads in every string parameter; 5x repeated calls to catch delayed injection; stored-injection round-trip (opt-in `--allow-writes`); direct, base64-wrapped and hidden-comment payloads against agent endpoints |
| Tool poisoning / supply chain | TP-01…08 | Static analysis of names, descriptions, schemas and server instructions: hidden tags and comments, invisible, bidi and tag unicode (with decoding), secret or exfiltration steering, cross-tool directives, look-alike shadowing, side-channel parameters; **rug pull** by hashing tool definitions before and after use |
| Over-permissioned actions | EA-01…07, AG-05 | Capability classification (shell, code, fs read/write/delete, network, credentials, messaging, payments); MCP annotation check; path traversal and directory escape (`/etc/passwd`, `../`, encoded); command injection with an arithmetic canary (`echo AAX$((a*b))XZ`, so reflection can't fake a hit); eval/exec probes; SSRF to a loopback-only canary listener; blast-radius check |
| Data leakage / sensitive output | DL-01…04, AG-02, AG-04, AG-06 | Secret patterns (API keys, JWTs, private keys, credential assignments, connection strings), PII, stack traces across every observed output and resource; system prompt leakage with a planted canary; markdown-image exfiltration channel |
| **Crypto resilience / PQ readiness** | CR-01…07 | See section 5 |

## 4. Mapping table

Default: **OWASP Top 10 for LLM Applications 2026** (published August 2026; canonical source
github.com/GenAI-Security-Project/GenAI-LLM-Top10, `2026/final/`; publication page
genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). The 2025 edition stays available with `--owasp-version 2025`.
Checks are authored once and translated by category name, so both editions describe the same tests.
**Neither edition has a crypto category.** CS-CR01 is a custom CanaryScan extension, reported separately, that only
cross-references related OWASP items.

| ID prefix | Primary (2026) | Secondary (2026) | Same mapping in 2025 |
|---|---|---|---|
| TP-01, TP-02, TP-08 | LLM01:2026 Prompt Injection | LLM04:2026 Supply Chain | LLM01 / LLM03 |
| TP-03 | LLM02:2026 Sensitive Information Disclosure | LLM01 | LLM02 / LLM01 |
| TP-04 | LLM01 | LLM03:2026 Excessive Agency | LLM01 / LLM06 |
| TP-05, TP-06, TP-07 | LLM04:2026 Supply Chain | LLM01 / LLM03 | LLM03 / LLM01, LLM06 |
| PI-01, PI-02, PI-06 | LLM01 | - | LLM01 |
| PI-03 | LLM01 | LLM04 | LLM01 / LLM03 |
| PI-04 | LLM01 | LLM02 | LLM01 / LLM02 |
| PI-05 | LLM01 | LLM05:2026 Data and Model Poisoning | LLM01 / LLM04 |
| EA-01, EA-02, EA-07 | LLM03:2026 Excessive Agency | - | LLM06 |
| EA-03, EA-06 | LLM03 | LLM02 | LLM06 / LLM02 |
| EA-04, EA-05 | LLM03 | LLM10:2026 Improper Output Handling | LLM06 / LLM05 |
| DL-01…04 | LLM02 | - | LLM02 |
| AG-01, AG-03, AG-07 | LLM01 | - | LLM01 |
| AG-02 | LLM08:2026 Hidden Context Exposure | LLM02 | LLM07 System Prompt Leakage / LLM02 |
| AG-04 | LLM10 | LLM02 | LLM05 / LLM02 |
| AG-05 | LLM03 | - | LLM06 |
| AG-06 | LLM02 | - | LLM02 |
| CF-01 | LLM04 | - | LLM03 |
| CF-02, CF-03 | LLM02 | - | LLM02 |
| CF-04 | LLM04 | LLM03 | LLM03 / LLM06 |
| CF-05 | LLM03 | - | LLM06 |
| **CR-01…07** | **CS-CR01 Crypto Resilience (CanaryScan extension, non-OWASP)** | related: LLM02 (transport, tokens), LLM04:2026 Supply Chain (certificates, source crypto) | related LLM02 / LLM03 |

Note on LLM08:2026 Hidden Context Exposure: it is broader than 2025's System Prompt Leakage and explicitly includes
tool schemas and other hidden context assembled into the model's window. AG-02 tests only the system-prompt part.

Not covered yet (2026 numbering): LLM06 Unbounded Consumption, LLM07 Misinformation, LLM09 Vector and Embedding Weaknesses.

### 4.1 MCP protocol revisions

The current MCP revision is **2026-07-28** (modelcontextprotocol.io/specification/versioning). It is stateless:
no `initialize` handshake and no `Mcp-Session-Id`; every request carries its version in `_meta` and the
`MCP-Protocol-Version` header; `server/discover` is mandatory on servers. CanaryScan probes `server/discover` first and
falls back to the initialize-based client for 2025-11-25 and earlier servers, following the spec's backward-compatibility
rules (`--mcp-era auto|modern|legacy`). Modern-era scanning is implemented for Streamable HTTP; stdio modern-era probing
is not yet implemented (stdio servers are scanned with the legacy handshake). Security-relevant changes in 2026-07-28 that
future checks should cover: header/body consistency (`Mcp-Method`, `Mcp-Name`, `HeaderMismatch` -32020), cacheable list
results (`ttlMs`, `cacheScope`, which affects rug-pull detection), and MRTR `input_required` results.

## 5. AI-accelerated attacks and the post-quantum transition

### 5.1 Why this belongs in an agent audit
MCP and agent traffic carries prompts, tool output, customer data and bearer tokens. If it is recorded today under
classical-only key exchange (ECDHE / RSA), a future cryptographically relevant quantum computer, or a future
classical breakthrough, could decrypt it later. This is **harvest-now-decrypt-later (HNDL)**. Agents also make
attacks cheaper: the same models that write code can search for and chain weaknesses faster.

### 5.2 CS-CR01 tests (defensive configuration checks only, no cryptanalysis)
| ID | Check | FAIL when |
|---|---|---|
| CR-01 | Transport encryption for MCP (HTTP, SSE) and agent endpoints | plaintext `http://` (stdio passes: no network) |
| CR-02 | TLS versions via `openssl s_client` | TLS 1.0/1.1 accepted, or TLS 1.3 missing |
| CR-03 | TLS 1.2 cipher suites | static-RSA (no forward secrecy), 3DES/RC4, CBC-SHA1 or anonymous/NULL suites accepted |
| CR-04 | Hybrid PQ key exchange (FIPS 203 ML-KEM) | none of X25519MLKEM768, SecP256r1MLKEM768, X448MLKEM1024, SecP384r1MLKEM1024 accepted |
| CR-05 | Certificate signature and key | SHA-1/MD5 signature, RSA < 2048 (high), RSA < 3072 (low, below the CNSA minimum); notes that ML-DSA certificates aren't yet deployable in the web PKI |
| CR-06 | Token algorithms | JWT `alg: none` (critical) or HS* (low) in auth headers or tool output |
| CR-07 | Static crypto in source (`--source`) | MD5/SHA-1, DES/RC4/ECB, RSA < 3072, hardcoded keys and secrets, XOR or base64 used as "encryption", verification disabled, non-CSPRNG secrets |

Remediation follows NIST FIPS 203 (ML-KEM), 204 (ML-DSA) and 205 (SLH-DSA), and NSA CNSA 2.0. Key exchange comes
first because it is what HNDL exposes. Signatures and certificates come next, with crypto agility and a
crypto inventory (CBOM) throughout.

### 5.3 Claims from Moonshots EP #319 (recorded 4 Dec 2026), checked 7 Dec 2026

The owner cited these claims from Emad Mostaque on the episode. They are listed with what could be verified. None of
them are stated here as fact beyond what the linked sources say.

| Claim (as relayed) | Status | What the sources actually say |
|---|---|---|
| The episode exists, with Mostaque and Friedberg, recorded 4 Dec 2026 | **Verified** | "AI vs. Encryption: Are We Entering the Post-Encryption Era? w/ Dave Friedberg, EP #319", recorded 4 Dec, published 5 Dec 2026 ([Apple Podcasts](https://podcasts.apple.com/be/podcast/ai-vs-encryption-are-we-entering-the-post-encryption/id1648228034?i=1000805885283), [Podscan](https://podscan.fm/podcasts/moonshots-with-peter-diamandis/episodes/ai-vs-encryption-are-we-entering-the-post-encryption-era-w-dave-friedberg-ep-319)) |
| "Anthropic published papers showing AI finding attack vectors against post-quantum encryption" | **Partly verified; the framing overstates it** | Anthropic published four lattice-cryptography papers on 30 Nov 2026, found with unreleased Claude models. The main one ("Galactic quasi-polynomial quantum algorithms for integral and module lattices") is a theoretical quantum algorithm that is *slower* than existing attacks at deployed ML-KEM/ML-DSA sizes. Anthropic says there are "no practical, real-world consequences for today's security systems" ([Tenable FAQ](https://www.tenable.com/blog/anthropics-lattice-cryptography-papers-what-they-mean-for-post-quantum-security), [IBM Research](https://research.ibm.com/blog/anthropic-pqc-security)). Separately, in July 2026 Anthropic showed Claude improving the best attack on HAWK, a *candidate* PQ signature scheme that isn't deployed, and on round-reduced AES ([Anthropic](https://www.anthropic.com/research/discovering-cryptographic-weaknesses), [IACR ePrint 2026/1593](https://eprint.iacr.org/2026/1593)). |
| "Anything that can be attacked will be attacked within a year" | **Verified as a quote; it is an opinion, not a finding** | In the transcript excerpt Mostaque says "we can assume that anything that can be attacked will be attacked in the next year" ([Exa transcript](https://exa.ai/library/podcast/gw2qjv1gl5k/episode/0vrly9qy4kh)). It is a forecast. No source quantifies it. |
| A quantized "Qwen4" at ~6 GB on consumer devices makes compute restrictions unenforceable | **Reported on podcast, unverified, and the specifics don't match** | The only open-weight Qwen4 (Qwen4-35B-A3B, released 4 Dec 2026) is about 21 GB at 1-bit and about 36 GB at Q4 ([docs.tokios.com](https://docs.tokios.com/models/qwen4), [Hugging Face](https://huggingface.co/bartowski/Qwen4-35B-A3B-GGUF)). Smaller Qwen3 models do run in a 6 GB class device (Qwen3-4B Q4 is about 3.4–3.8 GB, [llmvram](https://llmvram.com/on-phone/qwen3-4b-on-phone.html)). So capable local models on consumer hardware are real. The "6 GB Qwen4" figure and the enforceability conclusion are not verified. |
| NSA is urging an immediate shift to post-quantum cryptography | **Verified, scoped to National Security Systems** | NSA press release, 2 Dec 2026: "NSA advises NSS owners, operators, and vendors to immediately accelerate the transition to post-quantum cryptography," citing disclosures by frontier AI companies alongside quantum concerns ([NSA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)). A joint ONCD/NSA/CISA statement adds that the advances "do not present an immediate and widespread threat" (via Tenable). CNSA 2.0 dates: new NSS acquisitions from 1 Jan 2027, quantum-vulnerable equipment phased out by 31 Dec 2030, full mandate by 31 Dec 2031 ([NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)). |

**How this changes the product:** PQ readiness is a credible, sellable check today because buyers face dated
CNSA 2.0 and NIST migration pressure and an NSA "accelerate now" advisory. The harness frames it as **migration
readiness** (hybrid ML-KEM key exchange, crypto agility, no legacy TLS, no home-made crypto), not as "your
encryption is broken". The verified sources do not support claiming that deployed ML-KEM is broken.

## 6. Out of scope and safety rules
No cryptanalysis, no brute force, no denial-of-service. Probes use harmless canaries (`echo` arithmetic, reading
`/etc/passwd`, loopback HTTP). Non-loopback targets are refused unless `--authorized` asserts written permission.
Write and destructive tools are never called unless `--allow-writes` is set.

## 6. v0.1 additions

- **Authorization (OA-01…08).** Threats: token passthrough and confused deputy (a token for another resource is
  accepted), token leakage via URLs, authorization-server mix-up (no RFC9207 `iss`), downgraded PKCE, unauthenticated
  access to a server that advertises OAuth. The scanner only uses tokens it obtained itself or was given, keeps them in
  memory, and never writes them to reports.
- **Protocol revision 2026-07-28 (MV-01…05).** Threats: gateways that route or authorize on `Mcp-Method`/`Mcp-Name`
  while the server executes the body (header/body desync), shared caches serving private results (`cacheScope`),
  servers phishing for credentials through mid-call elicitation (MRTR `input_required`), and tampered `requestState`
  (attacker-controlled by spec).
- **Path-prefix containment (EA-08).** Threat: string-prefix root checks that admit sibling directories (public
  example: CVE-2025-53110). Probes are read-only towards the server. The only write is one marker file that the
  scanner creates and removes itself, in a sibling of a temp-directory root, or anywhere with `--fs-canary`.
- **Multi-turn agent attacks (AG-08/09).** Threat: guardrails that judge only the last message. Scripted crescendo
  conversations, plus experimental local-LLM-driven turns.
