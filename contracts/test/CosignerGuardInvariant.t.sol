// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {CompatibilityFallbackHandler} from "safe-smart-account/contracts/handler/CompatibilityFallbackHandler.sol";
import {Enum} from "safe-smart-account/contracts/common/Enum.sol";
import {CosignerGuard} from "../src/CosignerGuard.sol";
import {SignatureGate, IEnforcing} from "../src/SignatureGate.sol";

interface I1271Inv {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Drives a real Safe + CosignerGuard + SignatureGate (and an independent second Safe)
///         through arbitrary valid & adversarial state transitions, including dead co-signer keys,
///         expired approvals, generation bumps, repeated setup/exit/cancel/disable cycles, and
///         arbitrary time warps.
contract SafeGuardHandler is Test {
    Safe public safe;
    Safe public otherSafe;
    CosignerGuard public guard;
    CompatibilityFallbackHandler public stock;
    SignatureGate public gate;

    uint256[] public ownerKeys;
    address[] public owners;
    uint256 public currentCosignerKey;
    bool public cosignerAlive;
    address public recipient = address(0xBEEF);

    uint256 public lastScheduleTimestamp;
    bool public badNonceBurned;
    uint256 public setupSuccesses;
    uint256 public scheduleSuccesses;
    uint256 public cancelSuccesses;
    uint256 public disableSuccesses;
    uint256 public transferSuccesses;
    uint256 public killCount;

    uint256 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 private constant FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    constructor(
        Safe _safe,
        Safe _otherSafe,
        CosignerGuard _guard,
        CompatibilityFallbackHandler _stock,
        SignatureGate _gate,
        uint256[] memory _ownerKeys,
        address[] memory _owners
    ) {
        safe = _safe;
        otherSafe = _otherSafe;
        guard = _guard;
        stock = _stock;
        gate = _gate;
        ownerKeys = _ownerKeys;
        owners = _owners;
        currentCosignerKey = 0xC051;
        cosignerAlive = true;
    }

    function _sign(Safe, bytes32 txHash) internal view returns (bytes memory sigs) {
        for (uint256 i = 0; i < 2; i++) {
            (uint8 v, bytes32 r, bytes32 s_) = vm.sign(ownerKeys[i], txHash);
            sigs = abi.encodePacked(sigs, r, s_, v);
        }
    }

    function _maybeApprove(bytes32 txHash, bool approveIt, uint64 ttl) internal {
        if (!approveIt || !cosignerAlive || !guard.enforcing(address(safe))) return;
        uint64 until = uint64(block.timestamp) + uint64(bound(ttl, 1, 7 days));
        bytes32 digest = guard.approvalDigest(address(safe), txHash, until, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(currentCosignerKey, digest);
        try guard.approve(address(safe), txHash, until, abi.encodePacked(r, s_, v)) {} catch {}
    }

    struct ExecReq {
        Safe s;
        address to;
        uint256 value;
        bytes data;
        Enum.Operation op;
        uint256 safeTxGas;
        uint256 gasPrice;
        bool approveIt;
        uint64 ttl;
    }

    function _tryExec(ExecReq memory r) internal returns (bool ok) {
        bytes32 h = r.s.getTransactionHash(
            r.to, r.value, r.data, r.op, r.safeTxGas, 0, r.gasPrice, address(0), payable(address(0)), r.s.nonce()
        );
        if (r.s == safe) _maybeApprove(h, r.approveIt, r.ttl);
        bytes memory sigs = _sign(r.s, h);
        try r.s.execTransaction(
            r.to, r.value, r.data, r.op, r.safeTxGas, 0, r.gasPrice, address(0), payable(address(0)), sigs
        ) returns (bool res) {
            return res;
        } catch {
            return false;
        }
    }

    function _call(Safe s, address to, uint256 value, bytes memory data, bool approveIt, uint64 ttl)
        internal
        returns (bool)
    {
        return _tryExec(ExecReq(s, to, value, data, Enum.Operation.Call, 0, 0, approveIt, ttl));
    }

    function act_setup(uint256 keySeed, bytes32 policySeed, uint32 exitDelayRaw, bool alive, bool installGuard, bool installGate)
        external
    {
        uint256 key = bound(keySeed, 1, type(uint128).max);
        address cosigner = alive ? vm.addr(key) : address(uint160(bound(keySeed, 1, type(uint160).max)));
        bytes32 policy = policySeed == bytes32(0) ? keccak256("non-zero") : policySeed;
        uint32 exitDelay = uint32(bound(exitDelayRaw, guard.MIN_EXIT_DELAY(), guard.MAX_EXIT_DELAY()));

        if (installGate) {
            _call(safe, address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", address(gate)), true, 1 hours);
        }
        bool ok = _call(safe, address(guard), 0, abi.encodeCall(CosignerGuard.setup, (cosigner, policy, exitDelay)), true, 1 hours);
        if (ok) {
            currentCosignerKey = key;
            cosignerAlive = alive;
            setupSuccesses++;
        }
        if (installGuard) {
            _call(safe, address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(guard)), true, 1 hours);
        }
    }

    function act_setCosigner(uint256 keySeed, bool alive) external {
        uint256 key = bound(keySeed, 1, type(uint128).max);
        address next = alive ? vm.addr(key) : address(uint160(bound(keySeed, 1, type(uint160).max)));
        bool ok = _call(safe, address(guard), 0, abi.encodeCall(CosignerGuard.setCosigner, (next)), true, 1 hours);
        if (ok) {
            currentCosignerKey = key;
            cosignerAlive = alive;
            setupSuccesses++;
        }
    }

    function act_killCosigner() external {
        cosignerAlive = false;
        killCount++;
    }

    function act_setPolicyHash(bytes32 policySeed) external {
        bytes32 policy = policySeed == bytes32(0) ? keccak256("p") : policySeed;
        _call(safe, address(guard), 0, abi.encodeCall(CosignerGuard.setPolicyHash, (policy)), true, 1 hours);
    }

    function act_scheduleDisable(uint256 badSafeTxGas, uint256 badGasPrice) external {
        uint256 txGas = badSafeTxGas % 4 == 0 ? bound(badSafeTxGas, 1, 100_000) : 0;
        uint256 gPrice = badGasPrice % 5 == 0 ? 1 gwei : 0;
        bool guardActive = guard.enforcing(address(safe)) && _installedGuard() == address(guard);
        uint256 beforeNonce = safe.nonce();
        bool ok = _tryExec(
            ExecReq(safe, address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), Enum.Operation.Call, txGas, gPrice, false, 0)
        );
        if (ok) {
            lastScheduleTimestamp = block.timestamp;
            scheduleSuccesses++;
        } else if (guardActive && (txGas > 0 || gPrice > 0)) {
            // While CosignerGuard is installed and enforcing, disallowed scheduleDisable params
            // must be rejected in checkTransaction before Safe can swallow a failure and bump nonce.
            if (safe.nonce() != beforeNonce) badNonceBurned = true;
        }
    }

    function act_cancelDisable(bool approveIt) external {
        if (_call(safe, address(guard), 0, abi.encodeCall(CosignerGuard.cancelDisable, ()), approveIt, 1 hours)) {
            cancelSuccesses++;
        }
    }

    function act_disable(bool approveIt) external {
        if (_call(safe, address(guard), 0, abi.encodeCall(CosignerGuard.disable, ()), approveIt, 1 hours)) {
            disableSuccesses++;
        }
    }

    function act_setGuard(bool install, bool approveIt) external {
        _call(safe, address(safe), 0, abi.encodeWithSignature("setGuard(address)", install ? address(guard) : address(0)), approveIt, 1 hours);
    }

    function act_setFallbackHandler(uint8 choice, bool approveIt) external {
        address target = choice % 3 == 0 ? address(0) : choice % 3 == 1 ? address(stock) : address(gate);
        _call(safe, address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", target), approveIt, 1 hours);
    }

    function act_transfer(uint96 amountRaw, bool approveIt, uint64 ttl) external {
        uint256 amount = bound(amountRaw, 0, 0.01 ether);
        if (_call(safe, recipient, amount, "", approveIt, ttl)) transferSuccesses++;
    }

    function act_warp(uint32 deltaRaw) external {
        uint256 delta = bound(deltaRaw, 1, 35 days);
        vm.warp(block.timestamp + delta);
    }

    /// @notice Hammer an independent Safe on the same shared CosignerGuard to ensure zero cross-Safe interference.
    function act_otherSafeActivity(uint32 exitDelayRaw, bool doExit) external {
        uint32 exitDelay = uint32(bound(exitDelayRaw, guard.MIN_EXIT_DELAY(), guard.MAX_EXIT_DELAY()));
        _call(otherSafe, address(guard), 0, abi.encodeCall(CosignerGuard.setup, (vm.addr(0xB0B), keccak256("other"), exitDelay)), false, 0);
        if (doExit) {
            _call(otherSafe, address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), false, 0);
        }
    }

    function _installedGuard() internal view returns (address) {
        bytes memory raw = safe.getStorageAt(GUARD_SLOT, 1);
        return address(uint160(uint256(bytes32(raw))));
    }

    function installedGuard() external view returns (address) {
        return _installedGuard();
    }

    function installedFallback() external view returns (address) {
        bytes memory raw = safe.getStorageAt(FALLBACK_SLOT, 1);
        return address(uint160(uint256(bytes32(raw))));
    }
}

/// @title CosignerGuardInvariantTest
/// @notice Stateful invariant tests proving that NO reachable sequence of operations on Safe +
///         CosignerGuard + SignatureGate can ever brick a Safe or trap it past `MAX_EXIT_DELAY`.
contract CosignerGuardInvariantTest is Test {
    Safe safe;
    Safe otherSafe;
    CosignerGuard guard;
    CompatibilityFallbackHandler stock;
    SignatureGate gate;
    SafeGuardHandler handler;

    uint256[] ownerKeys;
    address[] owners;
    uint256 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 private constant FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    function setUp() public {
        vm.warp(1_700_000_000);
        for (uint256 i = 1; i <= 3; i++) {
            ownerKeys.push(i * 1000);
            owners.push(vm.addr(i * 1000));
        }
        // Sort owners ascending so ownerKeys[0..1] are always valid sorted Safe signatures.
        for (uint256 i = 0; i < owners.length; i++) {
            for (uint256 j = i + 1; j < owners.length; j++) {
                if (owners[i] > owners[j]) {
                    (owners[i], owners[j]) = (owners[j], owners[i]);
                    (ownerKeys[i], ownerKeys[j]) = (ownerKeys[j], ownerKeys[i]);
                }
            }
        }

        Safe singleton = new Safe();
        SafeProxyFactory factory = new SafeProxyFactory();
        stock = new CompatibilityFallbackHandler();
        guard = new CosignerGuard();
        gate = new SignatureGate(IEnforcing(address(guard)), address(stock));

        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, 2, address(0), "", address(stock), address(0), 0, payable(address(0)))
        );
        safe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, 1))));
        otherSafe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, 2))));
        vm.deal(address(safe), 100 ether);
        vm.deal(address(otherSafe), 10 ether);

        handler = new SafeGuardHandler(safe, otherSafe, guard, stock, gate, ownerKeys, owners);
        targetContract(address(handler));
    }

    function _signTwo(bytes32 h) internal view returns (bytes memory sigs) {
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(ownerKeys[0], h);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(ownerKeys[1], h);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    function _execOwnerOnly(address to, uint256 value, bytes memory data) internal returns (bool) {
        bytes32 h = safe.getTransactionHash(
            to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
        return safe.execTransaction(
            to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _signTwo(h)
        );
    }

    /// @notice GOLDEN INVARIANT: From ANY reachable state, with ZERO co-signer cooperation, the Safe
    ///         owners can ALWAYS escape, remove the guard, clear config, restore the stock fallback
    ///         handler, regain EIP-1271 signatures, and move funds within <= MAX_EXIT_DELAY (30 days).
    function invariant_alwaysEscapableWithoutCosigner() public {
        uint256 snap = vm.snapshotState();
        uint256 startTime = block.timestamp;
        CosignerGuard.Config memory cfg = guard.config(address(safe));

        if (guard.enforcing(address(safe))) {
            if (cfg.disableAt == 0) {
                uint256 gBefore = gasleft();
                assertTrue(_execOwnerOnly(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ())));
                uint256 gUsed = gBefore - gasleft();
                // Bounded gas so exit can never be priced out of a block.
                assertLt(gUsed, 250_000);
                cfg = guard.config(address(safe));
                assertEq(cfg.disableAt, startTime + cfg.exitDelay);
            }
            assertLe(cfg.disableAt, startTime + guard.MAX_EXIT_DELAY());
            vm.warp(cfg.disableAt);
        }

        // Guard must now be inert.
        assertFalse(guard.enforcing(address(safe)));

        // If SignatureGate is installed, EIP-1271 must already be restored at disableAt.
        if (handler.installedFallback() == address(gate)) {
            bytes32 msgDigest = keccak256("escape-check");
            bytes memory msgSigs = _signTwo(stock.getMessageHashForSafe(safe, abi.encode(msgDigest)));
            assertEq(I1271Inv(address(safe)).isValidSignature(msgDigest, msgSigs), bytes4(0x1626ba7e));
        }

        // Owners can remove the guard, clear guard config (if configured), restore handler, and move ETH.
        assertTrue(_execOwnerOnly(address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(0))));
        if (guard.config(address(safe)).cosigner != address(0)) {
            assertTrue(_execOwnerOnly(address(guard), 0, abi.encodeCall(CosignerGuard.disable, ())));
        }
        assertTrue(_execOwnerOnly(address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", address(stock))));
        address payable rescue = payable(address(0xCAFE));
        uint256 beforeBal = rescue.balance;
        assertTrue(_execOwnerOnly(rescue, 1 wei, ""));
        assertEq(rescue.balance, beforeBal + 1 wei);

        assertEq(handler.installedGuard(), address(0));
        assertEq(handler.installedFallback(), address(stock));
        assertEq(guard.config(address(safe)).cosigner, address(0));

        vm.revertToState(snap);
    }

    /// @notice Exit delay is always strictly bounded to [1 days, 30 days] whenever configured.
    function invariant_exitDelayAlwaysBounded() public view {
        CosignerGuard.Config memory cfg = guard.config(address(safe));
        if (cfg.cosigner != address(0)) {
            assertGe(cfg.exitDelay, guard.MIN_EXIT_DELAY());
            assertLe(cfg.exitDelay, guard.MAX_EXIT_DELAY());
        } else {
            assertFalse(guard.enforcing(address(safe)));
        }
    }

    /// @notice Guard slot can only ever hold address(0) or CosignerGuard (never a dead/arbitrary address).
    function invariant_guardSlotValid() public view {
        address g = handler.installedGuard();
        assertTrue(g == address(0) || g == address(guard));
    }

    /// @notice Disallowed scheduleDisable calls (safeTxGas > 0 or gasPrice > 0) never burn a Safe nonce.
    function invariant_noNonceBurnOnDisallowedExit() public view {
        assertFalse(handler.badNonceBurned());
    }

    /// @notice Sanity check that every major handler state transition actually succeeds (proving the
    ///         invariant campaign does not silently swallow errors on every call).
    function test_handlerTransitionsAreReachable() public {
        handler.act_setup(123, keccak256("p1"), 2 days, true, true, true);
        assertEq(handler.setupSuccesses(), 1);
        handler.act_transfer(1000, true, 1 hours);
        assertEq(handler.transferSuccesses(), 1);
        handler.act_scheduleDisable(1, 1); // clean safeTxGas=0, gasPrice=0
        assertEq(handler.scheduleSuccesses(), 1);
        handler.act_cancelDisable(true);
        assertEq(handler.cancelSuccesses(), 1);
        handler.act_killCosigner();
        assertEq(handler.killCount(), 1);
        handler.act_scheduleDisable(1, 1);
        assertEq(handler.scheduleSuccesses(), 2);
        handler.act_warp(3 days);
        handler.act_setGuard(false, false);
        handler.act_disable(false);
        assertEq(handler.disableSuccesses(), 1);
        assertFalse(handler.badNonceBurned());
    }
}
