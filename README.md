# Blind Hello — TLS Encrypted Client Hello (ECH)

**Follow the hostname from a plaintext ClientHello into an encrypted ClientHelloInner, and inspect what remains visible on the wire.**

## What It Is

TLS 1.3 (RFC 9846) encrypts the server’s certificate and application data. Without ECH, the initial ClientHello commonly reveals the destination hostname in SNI. Encrypted Client Hello ([RFC 9849, March 2026](https://www.rfc-editor.org/rfc/rfc9849.html); problem statement in RFC 8744) uses HPKE (RFC 9180) to seal an encoded ClientHelloInner containing SNI and other sensitive parameters. The visible ClientHelloOuter uses the provider’s public hostname.

The lesson: a protocol can be cryptographically flawless and still leak the metadata that actually matters. Both indicators are rendered separately throughout this demo — "the crypto is valid" and "your hostname leaked" are shown side by side, because both are true at once.

This lab is the first consumer of the fleet's HPKE hub: every seal and open runs the implementation from [crypto-lab-hpke-envelope](https://github.com/systemslibrarian/crypto-lab-hpke-envelope), imported as source and KAT-verified from this repo's own test suite. Nothing cryptographic is reimplemented here.

**Not production crypto — a teaching demo.** No packets leave the page; the wire and the DNS transaction are labelled models around real cryptographic operations.

## Exhibits

1. **The observer panel** (the headline): pick a destination, put two genuinely-built ClientHellos on the wire — plain and ECH — and watch the **same** observer parse both in stepped reveal (bytes → what it read → verdict). SNI is the visible symptom: without ECH the hostname is literally legible in the hex dump's ASCII column; with ECH the observer gets the decoy name while the private ClientHelloInner, including SNI and other sensitive parameters, is carried in the opaque HPKE payload. The observer also honestly reports what ECH does **not** hide: destination IP, ALPN, ECH's own presence, config_id, payload length. (The reveal collapses to instant under `prefers-reduced-motion`.)
2. **Inner and outer**: step through the construction — inner ClientHello, the emptied-and-padded `EncodedClientHelloInner`, the HPKE seal with `info = "tls ech" ‖ 0x00 ‖ ECHConfig`, and the outer-with-zeroed-payload that is the AAD. The splice step is **computed, not asserted**: it diffs the AAD against the final wire byte-for-byte and shows every differing byte falls inside the payload slot (zero outside). Then run the swap attack: rewrite the outer around the stolen ciphertext and watch the real AEAD open fail.
3. **The bootstrap problem** (the honest centerpiece): the ECH key arrives via the DNS HTTPS record (real RFC 9460 RDATA encoding shown). Run the lookup over plaintext DNS and the observer reads your destination before TLS ever starts; switch to encrypted DNS (modeled, labelled) to close the leak. The page names the dependency: when the ECHConfig is bootstrapped from DNS, a plaintext lookup leaks the destination first, so the lookup needs encrypted DNS — or the config must come by preconfiguration or another authenticated channel, which RFC 9849 §3.2 also allows.
4. **Break it yourself**: flip one bit of the ECHConfig public key, or use a stale key after the server rotates — the server's real HPKE decryption fails, fail-closed, and the retry_configs recovery path completes a successful second attempt.
5. **Whose key did you encrypt to?**: the config-authenticity attack. An active attacker substitutes their own ECHConfig (same public name, same config_id, their key); the client seals to it and **the attacker really decrypts and reads your destination** — valid cryptography, wrong recipient, rendered as ALARM not success. A delivery-channel table then shows why plaintext DNS is forgeable but retry_configs (inside the public name's certificate-authenticated TLS) is not.
6. **GREASE**: a client with no ECHConfig sends a fake ECH extension; the parsed extensions in the synthetic pair match on cipher suite, encapsulated-key length and payload length. This does not establish that whole handshakes are indistinguishable. If only ECH users sent ECH, ECH would be a selector.
7. **Deployment honesty**: RFC 9849 status, deployment examples, blocking versus authenticated retry/disablement and enterprise policy, and precisely what this demo does and does not prove.

## When to Use It

- To understand why "TLS is encrypted" and "your ISP knows every site you visit" were both true for two decades.
- To see the AAD-binding pattern — authenticate the envelope, encrypt the letter — in a deployed protocol.
- To understand why encrypted DNS and ECH only work as a pair.
- **Do NOT use it** as an ECH implementation, to assess your own network's ECH behavior, or as evidence that ECH defeats active adversaries or traffic analysis — it demonstrates a passive observer of the first packet, nothing more.

## Live Demo

<https://systemslibrarian.github.io/crypto-lab-blind-hello/> — pick a destination, send both ClientHellos, read the wire like an observer, break the config, and compare a GREASE client against the real thing.

## What Can Go Wrong

- **Plaintext DNS next to ECH** — the lookup for the ECH key announces the name ECH exists to hide. The protection is spent before TLS starts.
- **Stale ECHConfig** — DNS caches outlive key rotations; RFC 9849 describes trial decryption plus authenticated retry_configs. This lab models the authentication step; it does not implement the outer TLS handshake.
- **Tampered ECHConfig** — sealing to a corrupted key is a denial of ECH, not a disclosure: the decryption fails closed and the name stays inside the ciphertext.
- **Networks that block ECH** — dropping traffic can deny availability. After ECH rejection, [RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6) requires public-name authentication of the outer handshake; authentication or handshake failure must fail and must not be treated as a secure signal to disable ECH. After successful authentication and handshake completion, the rejected connection is aborted before application data. Supported retry_configs guide a new ECH attempt. If no retry config has a supported version, the server omits the ECH extension in EncryptedExtensions, or an earlier TLS version was negotiated, the authenticated result can securely disable ECH and guide a new connection without it.
- **Unauthenticated DNS configuration** — an attacker can strip or substitute ECH configurations before an ECH attempt ([§10.2](https://www.rfc-editor.org/rfc/rfc9849.html#section-10.2)); this differs from dropping an attempted ECH connection.
- **Enterprise policy** — managed clients may disable ECH under implementation-specific policy ([§8.2](https://www.rfc-editor.org/rfc/rfc9849.html#section-8.2)). This is protocol guidance, not a browser-product fallback test.
- **Companion connections** — a page can load fonts, scripts or images from other hosts. Their destination IPs or visible hostnames can identify the page even when its primary connection uses ECH and encrypted DNS.
- **A dedicated IP** — ECH hides *which* site behind a shared provider; an IP hosting one site identifies itself.
- **A substituted config** — ECH's privacy is only as trustworthy as the channel that delivered the ECHConfig. An attacker who can forge that channel (plaintext DNS) hands the client their own key and reads the destination with valid cryptography. Exhibit 5 runs this live.

## Real-World Usage

Cloudflare enables ECH across free zones; Firefox 118+ supports it when DoH is on; Chrome 117+ rolled it out alongside its secure-DNS support. China's national firewall has blocked ESNI/ECH-bearing TLS since 2020, and Russian authorities have moved to restrict hostname-hiding TLS extensions — ECH's deployment story is inseparable from the interests of the networks it blinds.

## How to Run Locally

This lab **consumes the HPKE hub as a sibling checkout** — clone both repos side by side:

```
git clone https://github.com/systemslibrarian/crypto-lab-hpke-envelope
git clone https://github.com/systemslibrarian/crypto-lab-blind-hello
cd crypto-lab-hpke-envelope && npm ci && cd ..
cd crypto-lab-blind-hello && npm ci
npm run dev        # serve
npm test           # unit tests + KATs (48)
npm run build      # typecheck + production build
npm run test:a11y  # WCAG 2.1 AA gate, 2 themes x 2 viewports (requires: npx playwright install chromium)
```

## Further reading

The reading section is visible outside `<main>`, before the footer. Its HTML and
this list are generated from `src/reading.json`; the build checks both copies.
DOI metadata, editions and author bylines were checked against Crossref and the
RFC Editor on **21 December 2026 UTC**. The four research papers that follow
the specifications were checked against OpenAlex on **23 December 2026 UTC**.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **TLS wire format.** E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 9846, RFC Editor, 2026. [doi:10.17487/RFC9846](https://doi.org/10.17487/RFC9846). Defines the TLS 1.3 handshake and extension structures shown on the modeled wire.
- **Encrypted Client Hello.** E. Rescorla, K. Oku, N. Sullivan, C. A. Wood. TLS Encrypted Client Hello. RFC 9849, RFC Editor, 2026. [doi:10.17487/RFC9849](https://doi.org/10.17487/RFC9849). Defines the ClientHelloInner and ClientHelloOuter encoding used by the ECH exhibit.
- **HPKE seal and open.** R. Barnes, K. Bhargavan, B. Lipp, C. Wood. Hybrid Public Key Encryption. RFC 9180, RFC Editor, 2022. [doi:10.17487/RFC9180](https://doi.org/10.17487/RFC9180). Defines the HPKE construction used to encrypt and open the private inner hello.
- **Hostname privacy context.** C. Huitema. Issues and Requirements for Server Name Identification (SNI) Encryption in TLS. RFC 8744, RFC Editor, 2020. [doi:10.17487/RFC8744](https://doi.org/10.17487/RFC8744). Background on the SNI privacy requirements that motivate ECH.
- **Formal privacy analysis of ECH.** K. Bhargavan, V. Cheval, C. A. Wood. A Symbolic Analysis of Privacy for TLS 1.3 with Encrypted Client Hello. Proceedings of the 2022 ACM SIGSAC Conference on Computer and Communications Security (CCS), pp. 365-379, 2022. [doi:10.1145/3548606.3559360](https://doi.org/10.1145/3548606.3559360). Gives the first mechanized analysis, in ProVerif, of the privacy of the TLS 1.3 handshake with and without ECH, and discusses the active attacks found on early ECH drafts and how the latest draft accounts for them: a formal look at the privacy that Exhibits 1 and 2 show on the wire.
- **Traffic analysis of encrypted DNS.** S. Siby, M. Juarez, C. Díaz, N. Vallina-Rodríguez, C. Troncoso. Encrypted DNS ⇒ Privacy? A Traffic Analysis Perspective. Network and Distributed System Security Symposium (NDSS), 2020. [doi:10.14722/ndss.2020.24301](https://doi.org/10.14722/ndss.2020.24301). Shows that traffic analysis of encrypted DNS still identifies the domains a user visits with high accuracy and that the standard padding schemes are not effective, a limit on the encrypted-DNS fix in the bootstrap exhibit (Exhibit 3).
- **Forging plaintext DNS answers.** K. Man, Z. Qian, Z. Wang, X. Zheng, Y. Huang, H. Duan. DNS Cache Poisoning Attack Reloaded: Revolutions with Side Channels. Proceedings of the 2020 ACM SIGSAC Conference on Computer and Communications Security (CCS), pp. 1337-1350, 2020. [doi:10.1145/3372297.3417280](https://doi.org/10.1145/3372297.3417280). Shows that an off-path attacker can still poison DNS resolver caches with forged answers by guessing the source port and the transaction ID separately through a side channel, the kind of forged plaintext DNS answer the substituted-config exhibit (Exhibit 5) assumes.
- **IP-based website fingerprinting.** N. P. Hoang, A. A. Niaki, P. Gill, M. Polychronakis. Domain name encryption is not enough: privacy leakage via IP-based website fingerprinting. Proceedings on Privacy Enhancing Technologies 2021(4), pp. 420-440, 2021. [doi:10.2478/popets-2021-0078](https://doi.org/10.2478/popets-2021-0078). Identifies 84% of more than 200,000 websites from destination IP addresses alone, assuming DoH, DoT and ECH everywhere, because pages load resources from several domains: the destination-IP leak the observer reports and the dedicated-IP and companion-connection limits of the deployment exhibit.

<!-- END GENERATED FURTHER READING -->

The Master Catalog identities for RFC 9849 and RFC 8744 remain unresolved after
bounded searches. Their publisher DOI metadata is verified; no IDs are invented.
The [verification record](docs/doi-verification.json) preserves the scope. This
bibliographic update does not complete the full literature/Accuracy rollout pass.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [HPKE Envelope](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [Blind Relay](https://systemslibrarian.github.io/crypto-lab-blind-relay/)
- [Downgrade Wire](https://systemslibrarian.github.io/crypto-lab-downgrade-wire/)

<!-- END GENERATED RELATED DEMOS -->

## Build & Verify

- **48 unit tests** (Vitest), all passing, including **known-answer tests from RFC 9180 Appendix A run through the consumed hub**: the two Base-mode vectors this lab's suite uses — A.1.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM) and A.2.1 (ChaCha20-Poly1305) — covering key derivation, encapsulation/decapsulation, the full key schedule, 10 of the RFC's 12 Base-mode vector encryptions with nonce sequencing — sequence numbers 0, 1, 2, 255 and 256 of each vector, five of the six the RFC prints, because the hub's vector file omits sequence number 4 — and all 6 exporter values. The ECH layer has no external ECH known-answer vectors in this suite; the ECH layer is verified by round-trip against the real HPKE, strict-parser fail-closed tests, AAD-binding/tamper tests, padding-equalization tests, and scoped GREASE extension-shape checks — and this README says so rather than inventing vectors.
- **Accessibility gate**: the production build is driven the way a visitor drives it — both ClientHellos observed, the destination changed so stale verdicts retire, the outer swapped, the lookup run over plaintext DNS and then DoH, the config tampered and recovered, the server key rotated, the substituted-config attack run, GREASE compared — and **scanned after every single step**, in both themes at 1280px and 380px. Nothing is injected into the page: reduced motion is asked for and asserted, so the lab's own `prefers-reduced-motion` block is exercised rather than bypassed. `violations` is not the whole oracle — the gate also fails on axe's `incomplete` bucket, on an arithmetic composite-aware contrast measurement (opacity and `color-mix()` included), on any scrolling region with no keyboard route, on any horizontal document overflow, and on any visible text left at `opacity: 0`. The Pages deploy is blocked on failure.
- **Deploy**: GitHub Actions checks out this repo and the hub side by side, runs typecheck → tests → build → a11y gate → Pages.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
