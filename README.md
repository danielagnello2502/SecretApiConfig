# Secret API Config — Encrypted Key Verification

`SecretApiConfig.sol` stores a four-part encrypted API secret and validates client submissions entirely within FHE, returning only an encrypted match flag.

> **Stack**: Solidity ^0.8.24 · Zama FHEVM `@fhevm/solidity/lib/FHE.sol` · Relayer SDK `@zama-fhe/relayer-sdk` · Network: Sepolia

---

## Navigator

- [Highlights](#-highlights)
- [Storage Model](#-storage-model)
- [Operational Flow](#-operational-flow)
- [Contract API](#-contract-api)
- [Setup](#-setup)
- [Frontend Blueprint](#-frontend-blueprint)
- [Directory Layout](#-directory-layout)
- [Security Posture](#-security-posture)
- [Test Checklist](#-test-checklist)
- [License](#-license)

---

## 🔑 Highlights

- **256-bit secret storage** — key split into four `euint64` parts, keeping ciphertexts on-chain.
- **Batch attestations** — all slices share the same proof to prevent mix-and-match attempts.
- **Encrypted verdicts** — each `checkKey` call produces an `ebool` handle tied to the request.
- **Access flexibility** — owner can grant private decrypt rights or publish results for observers.

---

## 🗄 Storage Model

```
Config {
  owner: address
  hasKey: bool
  keyParts: euint64[4]
}

Check {
  requester: address
  ts: uint64
  ok: ebool
  computed: bool
}
```

`nextCheckId[configId]` increments for each verification attempt.

---

## 🔁 Operational Flow

1. **Assign owner** — `setOwner(configId, newOwner)`.
2. **Upload key** — owner encrypts four slices and calls `setKey(configId, k0..k3, attestation)`.
3. **Rotate on demand** — use `rotateKey` with new ciphertexts; emits `KeyRotated`.
4. **Verify clients** — callers submit candidate slices via `checkKey(...)`; contract returns a handle.
5. **Access management** — owner decides between `grantAccess`, `makeCheckPublic`, or keeping default public handle.
6. **Finalise** — owner may log outcomes with `finalizeUse(configId, checkId, bool okPlain)`.

---

## 📜 Contract API

- `setOwner(bytes32 configId, address newOwner)`
- `setKey(bytes32 configId, externalEuint64 k0, externalEuint64 k1, externalEuint64 k2, externalEuint64 k3, bytes attestation)`
- `rotateKey(bytes32 configId, externalEuint64 k0, externalEuint64 k1, externalEuint64 k2, externalEuint64 k3, bytes attestation)`
- `checkKey(bytes32 configId, externalEuint64 c0, externalEuint64 c1, externalEuint64 c2, externalEuint64 c3, bytes attestation)`
- `grantAccess(bytes32 configId, uint256 checkId, address to)`
- `makeCheckPublic(bytes32 configId, uint256 checkId)`
- `finalizeUse(bytes32 configId, uint256 checkId, bool okPlain)`
- View helpers: `resultHandle(configId, checkId)`, `ownerOf(configId)`

Events: `OwnerSet`, `KeySet`, `KeyRotated`, `KeyCheck`, `AccessGranted`, `CheckPublic`, `Finalized`.

---

## 🛠 Setup

```bash
npm install
npx hardhat compile
npx hardhat run scripts/deploy.ts --network sepolia
```

Record the deployed contract address (e.g., `VITE_SECRET_API_CONFIG`).

---

## 🌐 Frontend Blueprint

- Slice the 256-bit secret deterministically (document endianness):
  ```ts
  function splitKey(keyBytes: Uint8Array): bigint[] { /* ... */ }
  ```
- Encrypt all slices in one session:
  ```ts
  const input = await relayer.createEncryptedInput({
    types: ["euint64", "euint64", "euint64", "euint64"],
    values: keyParts, // bigint[]
  });
  const { externalValues, proof } = await input.toExternal();
  await contract.setKey(configId, externalValues[0], externalValues[1], externalValues[2], externalValues[3], proof);
  ```
- Verification call mirrors the upload; after `KeyCheck` event fires, decrypt:
  ```ts
  const [ok] = await relayer.publicDecrypt([handle]);
  ```
- For private verdicts, rely on `grantAccess` and `userDecrypt`.

### UI scaffold

`frontend/public/index.html` already contains wallet wiring, buttons, and status boxes. Repurpose that markup for key uploads/checks by swapping in secret-config labels and ABI calls.

---

## 🗂 Directory Layout

```
.
├─ contracts/
│  └─ SecretApiConfig.sol
├─ scripts/
│  └─ deploy.ts
├─ abi/
│  └─ SecretApiConfig.json
├─ hardhat.config.ts
└─ package.json
```

---

## 🔐 Security Posture

- Handles are public immediately; adjust the contract if you require non-public responses.
- Owner key is critical—protect it or replace with multisig to prevent malicious rotations.
- Remove decrypted keys from client memory once encrypted to avoid accidental leakage.
- Attestations must cover all slices; mismatched proofs are rejected.

---

## ✅ Test Checklist

- [ ] Call `checkKey` before `setKey` — expect revert (`"not configured"`).
- [ ] Submit matching slices — decrypted result should be `true`.
- [ ] Flip one bit — decrypted result should be `false`.
- [ ] Use `grantAccess` and confirm only whitelisted addresses can `userDecrypt`.

---

## 📜 License

MIT — located in `LICENSE`.
