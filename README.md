# VeriEpoch — Proof for autonomous actions

[**Technical preview / Receipt Studio**](https://veriepoch.arcane-lynx-5744.chatgpt.site/)

VeriEpoch is an independent experimental implementation of portable receipts for AI-agent artifacts. It uses native Web Crypto to verify two signatures (Ed25519 and ML-DSA-65) and optionally match the original artifact using SHA-256.

**No token has been issued. No blockchain contracts, independent security audit, verified agent identity or proof of real-world execution are claimed.** Both signatures must validate; unsupported post-quantum verification is incomplete, never silently accepted.

## Reproduce v0.1
Requires Node.js 24 with native ML-DSA support (tested on 24.24.0). No API key, wallet, dependency install or paid service required.

```bash
node --test tests/receipt.test.mjs
node src/cli.mjs verify dist/demo-receipt.json dist/demo-artifact.txt
```

The packaged CLI, tests and synthetic sample can also be downloaded [here](https://veriepoch.arcane-lynx-5744.chatgpt.site/veriepoch-verifier.zip). The demo keys are ephemeral; the fixture contains public keys and signatures only. See the [receipt protocol](docs/PROTOCOL.md).

## Transparency
- Technical preview v0.1; 14 local automated checks passed, with clean and altered receipt checks also reproduced in a browser.
- Identity and action assertions are self-reported. An independent observer, trusted identity resolver, external timestamp and anchor are future work.
- Base Sepolia, Solana Devnet and Robinhood Chain Testnet are planned network targets; none is deployed or affiliated with VeriEpoch.
- VEPQ is a proposed ticker only, not a contract, offering or listing.
- This project is early-stage; no verified customer or community traction.

References: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [ERC-8004](https://ercs.ethereum.org/ERCS/erc-8004), [Sigstore](https://docs.sigstore.dev/quickstart/quickstart-cosign/).

Source is provided for inspection and reproducibility. An open-source license has not been selected. Please do not submit confidential files, credentials or wallet keys in issues.
