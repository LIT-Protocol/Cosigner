// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface ISafePreflight {
    function nonce() external view returns (uint256);

    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata signatures
    ) external payable returns (bool);
}

interface ICosignerGuardPreflight {
    struct Config {
        address cosigner;
        uint32 exitDelay;
        uint64 disableAt;
        bytes32 policyHash;
    }

    function config(address safe) external view returns (Config memory);

    function enforcing(address safe) external view returns (bool);
}

/// @title PreflightHelper
/// @notice Never deployed. Injected via `eth_call` state overrides before handing a Safe owner an
///         installation, exit, or removal batch. Executes the exact batch against the live Safe and
///         proves that installation succeeds, the guard computes the exact same Safe transaction
///         hash, callbacks still work, and the co-signer-free `scheduleDisable()` exit succeeds.
contract PreflightHelper {
    uint256 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 private constant FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
    bytes4 private constant SCHEDULE_DISABLE_SELECTOR = 0x23dc6d9a;
    bytes4 private constant NOT_APPROVED_SELECTOR = 0xc5d89109;
    bytes4 private constant ERC1271_SELECTOR = 0x1626ba7e;
    bytes4 private constant ERC721_RECEIVED = 0x150b7a02;
    bytes4 private constant ERC1155_RECEIVED = 0xf23a6e61;

    struct EnableCheck {
        address safe;
        address guard;
        address expectedCosigner;
        bytes32 expectedPolicyHash;
        uint32 expectedExitDelay;
        address expectedFallbackHandler;
        address installTo;
        bytes installData;
        uint8 installOperation;
    }

    function verifyEnable(EnableCheck calldata p) external returns (bool ok, string memory reason) {
        if (p.safe == address(0) || p.guard == address(0)) return (false, "zero safe or guard");
        if (p.expectedCosigner == address(0)) return (false, "zero cosigner");
        if (p.expectedPolicyHash == bytes32(0)) return (false, "zero policy hash");

        bytes memory sig = _preApprovedSig();
        uint256 startNonce = ISafePreflight(p.safe).nonce();

        // 1. Execute the exact installation transaction/batch.
        if (!_exec(p.safe, p.installTo, p.installData, p.installOperation, sig)) {
            return (false, "install batch failed");
        }
        if (ISafePreflight(p.safe).nonce() != startNonce + 1) {
            return (false, "nonce did not advance after install");
        }

        // 2. Verify guard slot and on-chain guard configuration.
        if (_slotAddr(p.safe, GUARD_SLOT) != p.guard) {
            return (false, "guard slot does not match target guard");
        }
        if (!ICosignerGuardPreflight(p.guard).enforcing(p.safe)) {
            return (false, "guard is not enforcing after install");
        }
        ICosignerGuardPreflight.Config memory cfg = ICosignerGuardPreflight(p.guard).config(p.safe);
        if (cfg.cosigner != p.expectedCosigner) return (false, "guard cosigner mismatch");
        if (cfg.policyHash != p.expectedPolicyHash) return (false, "guard policy hash mismatch");
        if (cfg.exitDelay != p.expectedExitDelay) return (false, "guard exit delay mismatch");
        if (cfg.disableAt != 0) return (false, "guard disableAt non-zero after install");

        // 3. If a SignatureGate was installed, verify EIP-1271 blocking and token callbacks.
        if (p.expectedFallbackHandler != address(0)) {
            if (_slotAddr(p.safe, FALLBACK_SLOT) != p.expectedFallbackHandler) {
                return (false, "fallback handler slot mismatch");
            }
            (bool sigOk, bytes memory sigOut) =
                p.safe.staticcall(abi.encodeWithSelector(ERC1271_SELECTOR, bytes32(uint256(1)), bytes("")));
            if (!sigOk || sigOut.length < 32 || abi.decode(sigOut, (bytes4)) != bytes4(0xffffffff)) {
                return (false, "signature gate did not block EIP-1271");
            }
            (bool nftOk, bytes memory nftOut) = p.safe.call(
                abi.encodeWithSelector(ERC721_RECEIVED, address(this), address(this), uint256(1), bytes(""))
            );
            if (!nftOk || nftOut.length < 32 || abi.decode(nftOut, (bytes4)) != ERC721_RECEIVED) {
                return (false, "ERC-721 callback failed through fallback handler");
            }
            (bool multiOk, bytes memory multiOut) = p.safe.call(
                abi.encodeWithSelector(
                    ERC1155_RECEIVED, address(this), address(this), uint256(1), uint256(1), bytes("")
                )
            );
            if (!multiOk || multiOut.length < 32 || abi.decode(multiOut, (bytes4)) != ERC1155_RECEIVED) {
                return (false, "ERC-1155 callback failed through fallback handler");
            }
        }

        // 4. Verify an unapproved transaction reverts with NotApproved(exactSafeTxHash), proving
        //    the guard computes the exact same SafeTx hash as this Safe.
        bytes32 probeHash = ISafePreflight(p.safe).getTransactionHash(
            p.safe, 0, "", 0, 0, 0, 0, address(0), address(0), startNonce + 1
        );
        (bool probeOk, bytes memory probeOut) = p.safe.call(
            abi.encodeCall(
                ISafePreflight.execTransaction,
                (p.safe, 0, "", 0, 0, 0, 0, address(0), payable(address(0)), sig)
            )
        );
        if (probeOk) return (false, "unapproved probe transaction was not blocked");
        if (keccak256(probeOut) != keccak256(abi.encodeWithSelector(NOT_APPROVED_SELECTOR, probeHash))) {
            return (false, "guard transaction hash mismatch");
        }
        if (ISafePreflight(p.safe).nonce() != startNonce + 1) {
            return (false, "reverted probe altered nonce");
        }

        // 5. Verify the co-signer-free exit path executes cleanly on this live Safe.
        if (!_exec(p.safe, p.guard, abi.encodeWithSelector(SCHEDULE_DISABLE_SELECTOR), 0, sig)) {
            return (false, "scheduleDisable exit failed without co-signer");
        }
        if (ISafePreflight(p.safe).nonce() != startNonce + 2) {
            return (false, "nonce did not advance after scheduleDisable");
        }
        ICosignerGuardPreflight.Config memory afterExit = ICosignerGuardPreflight(p.guard).config(p.safe);
        if (afterExit.disableAt != uint64(block.timestamp) + p.expectedExitDelay) {
            return (false, "scheduleDisable did not set expected disableAt");
        }

        return (true, "ok");
    }

    function verifyExit(address safe, address guard) external returns (bool ok, string memory reason) {
        bytes memory sig = _preApprovedSig();
        uint256 startNonce = ISafePreflight(safe).nonce();
        ICosignerGuardPreflight.Config memory before = ICosignerGuardPreflight(guard).config(safe);
        if (before.cosigner == address(0)) return (false, "guard is not configured");
        if (before.disableAt != 0) return (false, "exit already scheduled");

        if (!_exec(safe, guard, abi.encodeWithSelector(SCHEDULE_DISABLE_SELECTOR), 0, sig)) {
            return (false, "scheduleDisable transaction failed");
        }
        if (ISafePreflight(safe).nonce() != startNonce + 1) {
            return (false, "nonce did not advance");
        }
        ICosignerGuardPreflight.Config memory afterExit = ICosignerGuardPreflight(guard).config(safe);
        if (afterExit.disableAt != uint64(block.timestamp) + before.exitDelay) {
            return (false, "disableAt mismatch");
        }
        return (true, "ok");
    }

    function verifyRemove(
        address safe,
        address guard,
        address removeTo,
        bytes calldata removeData,
        uint8 removeOperation,
        address expectedFallbackHandler
    ) external returns (bool ok, string memory reason) {
        bytes memory sig = _preApprovedSig();
        uint256 startNonce = ISafePreflight(safe).nonce();

        if (!_exec(safe, removeTo, removeData, removeOperation, sig)) {
            return (false, "remove batch failed");
        }
        if (ISafePreflight(safe).nonce() != startNonce + 1) {
            return (false, "nonce did not advance after remove");
        }
        if (_slotAddr(safe, GUARD_SLOT) != address(0)) {
            return (false, "guard slot was not cleared");
        }
        if (ICosignerGuardPreflight(guard).enforcing(safe)) {
            return (false, "guard still enforcing after remove");
        }
        if (expectedFallbackHandler != address(0) && _slotAddr(safe, FALLBACK_SLOT) != expectedFallbackHandler) {
            return (false, "fallback handler was not restored");
        }
        return (true, "ok");
    }

    function _preApprovedSig() private view returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(address(this)))), bytes32(0), uint8(1));
    }

    function _exec(address safe, address to, bytes memory data, uint8 op, bytes memory sig) private returns (bool) {
        (bool ok, bytes memory out) = safe.call(
            abi.encodeCall(
                ISafePreflight.execTransaction, (to, 0, data, op, 0, 0, 0, address(0), payable(address(0)), sig)
            )
        );
        return ok && out.length == 32 && abi.decode(out, (bool));
    }

    function _slotAddr(address safe, uint256 slot) private view returns (address) {
        (bool ok, bytes memory out) = safe.staticcall(abi.encodeCall(ISafePreflight.getStorageAt, (slot, 1)));
        if (!ok || out.length < 64) return address(0);
        bytes memory raw = abi.decode(out, (bytes));
        if (raw.length < 32) return address(0);
        return address(uint160(uint256(bytes32(raw))));
    }
}
