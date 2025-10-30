// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { FHE, ebool, euint64, externalEuint64 } from "@fhevm/solidity/lib/FHE.sol";
import { SepoliaConfig } from "@fhevm/solidity/config/ZamaConfig.sol";

/// @title SecretApiConfig — зашифрованный API-ключ и приватная проверка совпадения
contract SecretApiConfig is SepoliaConfig {
    using FHE for *;

    struct Config {
        address owner;
        bool    hasKey;
        euint64[4] keyParts; // 256 бит в 4х uint64 (LE или BE — важно совпадать на фронте)
        // (опц. можно добавить срок годности, счётчик и т.п.)
    }

    struct Check {
        address requester;
        uint64  ts;
        ebool   ok;       // приватный флаг совпадения ключа
        bool    computed;
    }

    mapping(bytes32 => Config) private cfg;                 // configId => Config
    mapping(bytes32 => uint256) public nextCheckId;         // configId => next id
    mapping(bytes32 => mapping(uint256 => Check)) public checks; // configId => checkId => Check

    // --- events ---
    event OwnerSet(bytes32 indexed configId, address indexed owner);
    event KeySet(bytes32 indexed configId);
    event KeyRotated(bytes32 indexed configId);
    event KeyCheck(bytes32 indexed configId, uint256 indexed checkId, bytes32 okHandle);
    event AccessGranted(bytes32 indexed configId, uint256 indexed checkId, address indexed to);
    event CheckPublic(bytes32 indexed configId, uint256 indexed checkId);
    event Finalized(bytes32 indexed configId, uint256 indexed checkId, bool okPlain);

    // --- admin ---
    function setOwner(bytes32 configId, address newOwner) external {
        address cur = cfg[configId].owner;
        if (cur != address(0)) require(msg.sender == cur, "not owner");
        cfg[configId].owner = newOwner;
        emit OwnerSet(configId, newOwner);
    }

    /// @notice Установить API-ключ (4 части по 64 бита), attestation должен быть одним на все части.
    function setKey(
        bytes32 configId,
        externalEuint64 k0,
        externalEuint64 k1,
        externalEuint64 k2,
        externalEuint64 k3,
        bytes calldata attestation
    ) public { // <- было external
        require(msg.sender == cfg[configId].owner, "not owner");
        euint64 p0 = FHE.fromExternal(k0, attestation);
        euint64 p1 = FHE.fromExternal(k1, attestation);
        euint64 p2 = FHE.fromExternal(k2, attestation);
        euint64 p3 = FHE.fromExternal(k3, attestation);

        cfg[configId].keyParts = [p0, p1, p2, p3];
        cfg[configId].hasKey = true;

        FHE.allowThis(cfg[configId].keyParts[0]);
        FHE.allowThis(cfg[configId].keyParts[1]);
        FHE.allowThis(cfg[configId].keyParts[2]);
        FHE.allowThis(cfg[configId].keyParts[3]);

        FHE.allow(cfg[configId].keyParts[0], msg.sender);
        FHE.allow(cfg[configId].keyParts[1], msg.sender);
        FHE.allow(cfg[configId].keyParts[2], msg.sender);
        FHE.allow(cfg[configId].keyParts[3], msg.sender);

        emit KeySet(configId);
    }


    function rotateKey(
        bytes32 configId,
        externalEuint64 k0,
        externalEuint64 k1,
        externalEuint64 k2,
        externalEuint64 k3,
        bytes calldata attestation
    ) external {
        require(msg.sender == cfg[configId].owner, "not owner");
        setKey(configId, k0, k1, k2, k3, attestation);
        emit KeyRotated(configId);
    }

    /// @notice Приватная проверка ключа: ok = AND_i (candidate[i] == stored[i]).
    /// Возвращает checkId и эмитит handle результата.
    function checkKey(
        bytes32 configId,
        externalEuint64 c0,
        externalEuint64 c1,
        externalEuint64 c2,
        externalEuint64 c3,
        bytes calldata attestation
    ) public returns (uint256 checkId) {
        Config storage C = cfg[configId];
        require(C.owner != address(0) && C.hasKey, "not configured");

        // Меньше локалов: один аккумулятор ebool
        ebool ok = FHE.eq(FHE.fromExternal(c0, attestation), C.keyParts[0]);
        ok = FHE.and(ok, FHE.eq(FHE.fromExternal(c1, attestation), C.keyParts[1]));
        ok = FHE.and(ok, FHE.eq(FHE.fromExternal(c2, attestation), C.keyParts[2]));
        ok = FHE.and(ok, FHE.eq(FHE.fromExternal(c3, attestation), C.keyParts[3]));

        // Резервируем id и сразу пишем в storage
        checkId = nextCheckId[configId]++;
        Check storage R = checks[configId][checkId];
        R.requester = msg.sender;
        R.ts = uint64(block.timestamp);
        R.ok = ok;
        R.computed = true;

        // Доступы и паблик-дешифр
        FHE.allowThis(R.ok);
        FHE.allow(R.ok, C.owner);
        FHE.makePubliclyDecryptable(R.ok);

        emit KeyCheck(configId, checkId, FHE.toBytes32(R.ok));
    }

    /// @notice (опц.) Выдать доступ конкретному адресу к флагу результата
    function grantAccess(bytes32 configId, uint256 checkId, address to) external {
        require(msg.sender == cfg[configId].owner, "not owner");
        require(to != address(0), "bad addr");
        FHE.allow(checks[configId][checkId].ok, to);
        emit AccessGranted(configId, checkId, to);
    }

    /// @notice (опц.) Сделать результат публичным (если выключили by default)
    function makeCheckPublic(bytes32 configId, uint256 checkId) external {
        require(msg.sender == cfg[configId].owner, "not owner");
        FHE.makePubliclyDecryptable(checks[configId][checkId].ok);
        emit CheckPublic(configId, checkId);
    }

    /// @notice (опц.) Финализировать действие на основе plain bool (после дешифровки оффчейн)
    function finalizeUse(bytes32 configId, uint256 checkId, bool okPlain) external {
        require(msg.sender == cfg[configId].owner, "not owner");
        // здесь можно, например, обновить счётчик успешных проверок/выдать токен/разблокировать операцию
        emit Finalized(configId, checkId, okPlain);
    }

    // --- getters ---
    function resultHandle(bytes32 configId, uint256 checkId) external view returns (bytes32) {
        require(checks[configId][checkId].computed, "no result");
        return FHE.toBytes32(checks[configId][checkId].ok);
    }

    function ownerOf(bytes32 configId) external view returns (address) { return cfg[configId].owner; }
}
