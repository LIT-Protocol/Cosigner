// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeL2} from "safe-smart-account/contracts/SafeL2.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Enum} from "safe-smart-account/contracts/common/Enum.sol";
import {CosignerGuard} from "../src/CosignerGuard.sol";
import {SimHelper} from "../src/SimHelper.sol";

contract Token {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract CosignerGuardTest is Test {
    Safe safe;
    CosignerGuard guard;
    uint256[] ownerKeys;
    address[] owners;
    uint256 cosignerKey = 0xC051;
    uint64 constant UNTIL = 1 days;
    address cosigner;
    address recipient = address(0xBEEF);
    bytes32 constant POLICY = keccak256("policy-v1");

    function setUp() public {
        Safe singleton = new Safe();
        SafeProxyFactory factory = new SafeProxyFactory();
        for (uint256 i = 1; i <= 3; i++) {
            ownerKeys.push(i * 1000);
            owners.push(vm.addr(i * 1000));
        }
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, 2, address(0), "", address(0), address(0), 0, payable(address(0)))
        );
        safe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, 1))));
        vm.deal(address(safe), 100 ether);

        guard = new CosignerGuard();
        cosigner = vm.addr(cosignerKey);

        // Onboarding: configure the guard, then install it.
        _exec(address(guard), 0, abi.encodeCall(CosignerGuard.setup, (cosigner, POLICY, 7 days)), 0);
        _exec(address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(guard)), 0);
        assertTrue(guard.enforcing(address(safe)));
    }

    // ------------------------------------------------------------------ helpers

    function _hash(address to, uint256 value, bytes memory data, uint256 gasPrice) internal view returns (bytes32) {
        return safe.getTransactionHash(
            to, value, data, Enum.Operation.Call, 0, 0, gasPrice, address(0), payable(address(0)), safe.nonce()
        );
    }

    function _ownerSigs(bytes32 txHash) internal view returns (bytes memory sigs) {
        // Two of three owners, sorted by address as the Safe requires.
        address a = owners[0];
        address b = owners[1];
        (uint256 ka, uint256 kb) = (ownerKeys[0], ownerKeys[1]);
        if (a > b) (ka, kb) = (kb, ka);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(ka, txHash);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(kb, txHash);
        sigs = abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    function _exec(address to, uint256 value, bytes memory data, uint256 gasPrice) internal returns (bool) {
        bytes32 txHash = _hash(to, value, data, gasPrice);
        return safe.execTransaction(
            to, value, data, Enum.Operation.Call, 0, 0, gasPrice, address(0), payable(address(0)), _ownerSigs(txHash)
        );
    }

    /// Signs with the owners first, so that the revert expectation lands on execTransaction itself.
    function _execReverts(address to, uint256 value, bytes memory data, uint256 gasPrice, bytes memory err) internal {
        bytes memory sigs = _ownerSigs(_hash(to, value, data, gasPrice));
        if (err.length == 0) vm.expectRevert();
        else vm.expectRevert(err);
        safe.execTransaction(
            to, value, data, Enum.Operation.Call, 0, 0, gasPrice, address(0), payable(address(0)), sigs
        );
    }

    function _approve(bytes32 txHash, uint256 key) internal {
        _approveUntil(txHash, key, uint64(block.timestamp + 1 hours));
    }

    function _signApproval(bytes32 txHash, uint256 key, uint64 until) internal view returns (bytes memory) {
        bytes32 digest = guard.approvalDigest(address(safe), txHash, until, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _approveUntil(bytes32 txHash, uint256 key, uint64 until) internal {
        guard.approve(address(safe), txHash, until, _signApproval(txHash, key, until));
    }

    function test_approvalExpires() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        uint64 until = uint64(block.timestamp + 1 hours);
        _approveUntil(txHash, cosignerKey, until);
        vm.warp(until + 1);
        _execReverts(recipient, 1 ether, "", 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, txHash));
        // A fresh approval of the same transaction makes it executable again.
        _approveUntil(txHash, cosignerKey, until + 1 hours);
        assertTrue(_exec(recipient, 1 ether, "", 0));
    }

    function test_approvalIsGoodThroughItsLastSecond() public {
        uint64 until = uint64(block.timestamp + 1 hours);
        _approveUntil(_hash(recipient, 1 ether, "", 0), cosignerKey, until);
        vm.warp(until);
        assertTrue(_exec(recipient, 1 ether, "", 0));
    }

    function test_olderApprovalCannotShortenANewerOne() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        uint64 later = uint64(block.timestamp + 2 hours);
        _approveUntil(txHash, cosignerKey, later);
        _approveUntil(txHash, cosignerKey, uint64(block.timestamp + 1 hours));
        assertEq(guard.approvedUntil(address(safe), txHash), later);
    }

    function test_validUntilIsPartOfWhatIsSigned() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 digest = guard.approvalDigest(address(safe), txHash, until, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, digest);
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, until + 365 days, abi.encodePacked(r, s, v));
    }

    // ------------------------------------------------------------------ approval gate

    function test_blocksWithoutApproval() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        _execReverts(recipient, 1 ether, "", 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, txHash));
        assertEq(recipient.balance, 0);
    }

    function test_executesWithApproval() public {
        _approve(_hash(recipient, 1 ether, "", 0), cosignerKey);
        assertTrue(_exec(recipient, 1 ether, "", 0));
        assertEq(recipient.balance, 1 ether);
    }

    function test_approvalIsForOneTransactionOnly() public {
        _approve(_hash(recipient, 1 ether, "", 0), cosignerKey);
        _exec(recipient, 1 ether, "", 0);
        // Same payload, next nonce: a different hash, so it needs a fresh approval.
        _execReverts(recipient, 1 ether, "", 0, "");
        // A different amount at the approved nonce would also have been a different hash.
        assertEq(recipient.balance, 1 ether);
    }

    function test_rejectsApprovalFromWrongKey() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        bytes32 digest = guard.approvalDigest(address(safe), txHash, UNTIL, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKeys[0], digest);
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, UNTIL, abi.encodePacked(r, s, v));
    }

    function test_rejectsRawSafeTxHashSignature() public {
        // The co-signer never signs a bare Safe transaction hash; such a signature is useless here.
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, txHash);
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, UNTIL, abi.encodePacked(r, s, v));
    }

    function test_rejectsMalleableSignature() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        bytes32 digest = guard.approvalDigest(address(safe), txHash, UNTIL, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, digest);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory flipped = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, UNTIL, flipped);
    }

    function test_approvalForAnotherSafeDoesNotCount() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        address other = address(0x5AFE);
        vm.prank(other);
        guard.setup(cosigner, POLICY, 7 days);
        bytes32 digest = guard.approvalDigest(other, txHash, UNTIL, guard.generation(other));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, digest);
        guard.approve(other, txHash, UNTIL, abi.encodePacked(r, s, v));
        _execReverts(recipient, 1 ether, "", 0, "");
    }

    // ------------------------------------------------------------------ configuration is gated too

    function test_configChangesNeedApproval() public {
        bytes memory setPolicy = abi.encodeCall(CosignerGuard.setPolicyHash, (keccak256("evil")));
        _execReverts(address(guard), 0, setPolicy, 0, "");

        bytes memory setCosigner = abi.encodeCall(CosignerGuard.setCosigner, (address(0xBAD)));
        _execReverts(address(guard), 0, setCosigner, 0, "");

        bytes memory removeGuard = abi.encodeWithSignature("setGuard(address)", address(0));
        _execReverts(address(safe), 0, removeGuard, 0, "");

        _approve(_hash(address(guard), 0, setPolicy, 0), cosignerKey);
        _exec(address(guard), 0, setPolicy, 0);
        assertEq(guard.config(address(safe)).policyHash, keccak256("evil"));
    }

    function test_setupCannotBeRepeated() public {
        bytes memory again = abi.encodeCall(CosignerGuard.setup, (address(0xBAD), POLICY, 1 days));
        _approve(_hash(address(guard), 0, again, 0), cosignerKey);
        // The Safe swallows the inner revert into GS013 when safeTxGas and gasPrice are zero.
        _execReverts(address(guard), 0, again, 0, bytes("GS013"));
    }

    function test_exitDelayBounds() public {
        vm.startPrank(address(0x1111));
        vm.expectRevert(CosignerGuard.BadExitDelay.selector);
        guard.setup(cosigner, POLICY, 1 days - 1);
        vm.expectRevert(CosignerGuard.BadExitDelay.selector);
        guard.setup(cosigner, POLICY, 30 days + 1);
        vm.expectRevert(CosignerGuard.ZeroCosigner.selector);
        guard.setup(address(0), POLICY, 7 days);
        vm.expectRevert(CosignerGuard.ZeroPolicyHash.selector);
        guard.setup(cosigner, bytes32(0), 7 days);
        vm.stopPrank();
    }

    function test_configChangesInvalidatePriorApprovals() public {
        // Pre-approve a transaction at the next nonce under the old cosigner/policy.
        bytes32 nextTx = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 1
        );
        _approve(nextTx, cosignerKey);
        assertTrue(guard.approved(address(safe), nextTx));

        // Rotate cosigner: previously approved hash is invalidated.
        uint256 newKey = 0xC052;
        bytes memory rotate = abi.encodeCall(CosignerGuard.setCosigner, (vm.addr(newKey)));
        _approve(_hash(address(guard), 0, rotate, 0), cosignerKey);
        assertTrue(_exec(address(guard), 0, rotate, 0));
        assertFalse(guard.approved(address(safe), nextTx));
        _execReverts(recipient, 1 ether, "", 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, nextTx));

        // Changing policy hash also invalidates prior approvals.
        bytes32 afterPolicyTx = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 1
        );
        _approve(afterPolicyTx, newKey);
        assertTrue(guard.approved(address(safe), afterPolicyTx));
        bytes memory setPol = abi.encodeCall(CosignerGuard.setPolicyHash, (keccak256("policy-v2")));
        _approve(_hash(address(guard), 0, setPol, 0), newKey);
        assertTrue(_exec(address(guard), 0, setPol, 0));
        assertFalse(guard.approved(address(safe), afterPolicyTx));
    }

    function test_canReSetupAfterExit() public {
        _exec(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0);
        vm.warp(guard.config(address(safe)).disableAt);
        assertFalse(guard.enforcing(address(safe)));

        uint256 newKey = 0xC053;
        bytes32 newPolicy = keccak256("policy-v2");
        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.setup, (vm.addr(newKey), newPolicy, 3 days)), 0));
        assertTrue(guard.enforcing(address(safe)));
        CosignerGuard.Config memory cfg = guard.config(address(safe));
        assertEq(cfg.cosigner, vm.addr(newKey));
        assertEq(cfg.policyHash, newPolicy);
        assertEq(cfg.exitDelay, 3 days);
        assertEq(cfg.disableAt, 0);
        _execReverts(recipient, 1 ether, "", 0, "");
    }

    // ------------------------------------------------------------------ the exit

    function test_exitNeedsNoCosignerButWaitsOutTheDelay() public {
        bytes memory schedule = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        assertTrue(_exec(address(guard), 0, schedule, 0));
        uint64 at = guard.config(address(safe)).disableAt;
        assertEq(at, block.timestamp + 7 days);

        // Still enforcing during the delay.
        vm.warp(at - 1);
        _execReverts(recipient, 1 ether, "", 0, "");

        // After it, the Safe is free and can remove the guard.
        vm.warp(at);
        assertFalse(guard.enforcing(address(safe)));
        assertTrue(_exec(recipient, 1 ether, "", 0));
        assertTrue(_exec(address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(0)), 0));
    }

    function test_exitCannotCarryAGasRefund() public {
        // With a gas price set, the Safe would pay a refund to the executor. Not exempt.
        bytes memory schedule = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        _execReverts(address(guard), 0, schedule, 1 gwei, "");
    }

    function test_exitCannotBeRestartedToPushTheDate() public {
        bytes memory schedule = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        _exec(address(guard), 0, schedule, 0);
        bytes32 txHash = _hash(address(guard), 0, schedule, 0);
        _execReverts(address(guard), 0, schedule, 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, txHash));
    }

    function test_exitCannotBurnNoncesWithSafeTxGas() public {
        bytes memory schedule = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        uint256 startNonce = safe.nonce();

        // Non-zero safeTxGas is never exempt, even before an exit is scheduled (otherwise a tight
        // outer gas limit could fail scheduleDisable internally, pass GS013, and advance nonce).
        bytes32 h1 = safe.getTransactionHash(
            address(guard), 0, schedule, Enum.Operation.Call, 1, 0, 0, address(0), payable(address(0)), startNonce
        );
        bytes memory sigs1 = _ownerSigs(h1);
        vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, h1));
        safe.execTransaction(
            address(guard), 0, schedule, Enum.Operation.Call, 1, 0, 0, address(0), payable(address(0)), sigs1
        );
        assertEq(safe.nonce(), startNonce);

        // Once scheduled, calling scheduleDisable again with safeTxGas > 0 is also blocked before
        // Safe can swallow DisableAlreadyScheduled and bump nonce.
        assertTrue(_exec(address(guard), 0, schedule, 0));
        uint256 afterSchedule = safe.nonce();
        bytes32 h2 = safe.getTransactionHash(
            address(guard), 0, schedule, Enum.Operation.Call, 1, 0, 0, address(0), payable(address(0)), afterSchedule
        );
        bytes memory sigs2 = _ownerSigs(h2);
        vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, h2));
        safe.execTransaction(
            address(guard), 0, schedule, Enum.Operation.Call, 1, 0, 0, address(0), payable(address(0)), sigs2
        );
        assertEq(safe.nonce(), afterSchedule);
    }

    function test_priorSignatureCannotBeReplayedAfterPolicyChange() public {
        bytes32 txHash = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 1
        );
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 oldDigest = guard.approvalDigest(address(safe), txHash, until, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, oldDigest);
        bytes memory sig = abi.encodePacked(r, s, v);

        guard.approve(address(safe), txHash, until, sig);
        assertTrue(guard.approved(address(safe), txHash));

        // Tighten policy: invalidates stored approval AND prevents replaying the published signature.
        bytes memory setPol = abi.encodeCall(CosignerGuard.setPolicyHash, (keccak256("policy-v2")));
        _approve(_hash(address(guard), 0, setPol, 0), cosignerKey);
        assertTrue(_exec(address(guard), 0, setPol, 0));
        assertFalse(guard.approved(address(safe), txHash));

        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, until, sig);
        _execReverts(recipient, 1 ether, "", 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, txHash));
    }

    function test_priorSignatureCannotBeReplayedAfterCosignerRoundTrip() public {
        bytes32 txHash = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 2
        );
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 oldDigest = guard.approvalDigest(address(safe), txHash, until, guard.generation(address(safe)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, oldDigest);
        bytes memory oldSig = abi.encodePacked(r, s, v);

        // Rotate cosigner A -> B -> A.
        uint256 keyB = 0xC052;
        bytes memory toB = abi.encodeCall(CosignerGuard.setCosigner, (vm.addr(keyB)));
        _approve(_hash(address(guard), 0, toB, 0), cosignerKey);
        assertTrue(_exec(address(guard), 0, toB, 0));

        bytes memory backToA = abi.encodeCall(CosignerGuard.setCosigner, (cosigner));
        _approve(_hash(address(guard), 0, backToA, 0), keyB);
        assertTrue(_exec(address(guard), 0, backToA, 0));

        // Even though cosigner is A again, the epoch changed so oldSig cannot be replayed.
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), txHash, until, oldSig);
    }

    function test_cancelDisableAndReSetupInvalidateAndBlockReplay() public {
        bytes32 nextTx = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 2
        );
        uint64 until = uint64(block.timestamp + 10 days);
        bytes memory sig1 = _signApproval(nextTx, cosignerKey, until);
        guard.approve(address(safe), nextTx, until, sig1);

        // Schedule and cancel exit: generation bumps, voiding sig1 and blocking replay.
        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0));
        bytes memory cancel = abi.encodeCall(CosignerGuard.cancelDisable, ());
        _approve(_hash(address(guard), 0, cancel, 0), cosignerKey);
        assertTrue(_exec(address(guard), 0, cancel, 0));
        assertFalse(guard.approved(address(safe), nextTx));
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), nextTx, until, sig1);

        // Exit completely, then re-setup with the SAME cosigner: old signature still cannot replay.
        bytes32 laterTx = safe.getTransactionHash(
            recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce() + 2
        );
        bytes memory sig2 = _signApproval(laterTx, cosignerKey, until);
        guard.approve(address(safe), laterTx, until, sig2);

        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0));
        vm.warp(guard.config(address(safe)).disableAt);
        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.setup, (cosigner, POLICY, 3 days)), 0));
        assertFalse(guard.approved(address(safe), laterTx));
        vm.expectRevert(CosignerGuard.BadSignature.selector);
        guard.approve(address(safe), laterTx, until, sig2);
    }

    function test_approveRejectsExpiredAndExitedSafes() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);

        // Zero validUntil rejected.
        bytes memory sig0 = _signApproval(txHash, cosignerKey, 0);
        vm.expectRevert(CosignerGuard.ApprovalExpired.selector);
        guard.approve(address(safe), txHash, 0, sig0);

        // Already-expired validUntil rejected.
        vm.warp(1000);
        uint64 past = uint64(block.timestamp - 1);
        bytes memory sigPast = _signApproval(txHash, cosignerKey, past);
        vm.expectRevert(CosignerGuard.ApprovalExpired.selector);
        guard.approve(address(safe), txHash, past, sigPast);

        // Exited Safe rejected.
        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0));
        vm.warp(guard.config(address(safe)).disableAt);
        uint64 future = uint64(block.timestamp + 1 hours);
        bytes memory sigFuture = _signApproval(txHash, cosignerKey, future);
        vm.expectRevert(CosignerGuard.NotEnforcing.selector);
        guard.approve(address(safe), txHash, future, sigFuture);
    }

    function test_olderApprovalReplayDoesNotEmitEvent() public {
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        uint64 later = uint64(block.timestamp + 2 hours);
        uint64 earlier = uint64(block.timestamp + 1 hours);
        _approveUntil(txHash, cosignerKey, later);

        vm.recordLogs();
        _approveUntil(txHash, cosignerKey, earlier);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 0);
        assertEq(guard.approvedUntil(address(safe), txHash), later);
    }

    function test_disableRequiresApprovalWhileInstalledAndResetsAfterRemoval() public {
        bytes memory disableCall = abi.encodeCall(CosignerGuard.disable, ());
        // While guard is installed and enforcing, disable() requires approval.
        _execReverts(address(guard), 0, disableCall, 0, "");

        // Removing the guard via approved setGuard(0) lets the Safe call disable() directly to
        // wipe stale config and immediately re-setup with a different exit delay.
        bytes memory removeGuard = abi.encodeWithSignature("setGuard(address)", address(0));
        _approve(_hash(address(safe), 0, removeGuard, 0), cosignerKey);
        assertTrue(_exec(address(safe), 0, removeGuard, 0));

        // Still configured until disable() is called.
        assertTrue(guard.enforcing(address(safe)));
        uint64 genBefore = guard.generation(address(safe));
        assertTrue(_exec(address(guard), 0, disableCall, 0));
        assertFalse(guard.enforcing(address(safe)));
        assertEq(guard.config(address(safe)).cosigner, address(0));
        assertEq(guard.config(address(safe)).policyHash, bytes32(0));
        assertEq(guard.config(address(safe)).exitDelay, 0);
        assertEq(guard.config(address(safe)).disableAt, 0);
        assertEq(guard.generation(address(safe)), genBefore + 1);

        // Calling disable() again when not set up reverts.
        vm.prank(address(safe));
        vm.expectRevert(CosignerGuard.NotSetUp.selector);
        guard.disable();

        // Can immediately setup again with a new exitDelay (e.g. 2 days).
        assertTrue(_exec(address(guard), 0, abi.encodeCall(CosignerGuard.setup, (cosigner, POLICY, 2 days)), 0));
        assertEq(guard.config(address(safe)).exitDelay, 2 days);
    }

    function test_unapprovedAtTimestampZeroIsBlocked() public {
        vm.warp(0);
        bytes32 txHash = _hash(recipient, 1 ether, "", 0);
        assertFalse(guard.approved(address(safe), txHash));
        _execReverts(recipient, 1 ether, "", 0, abi.encodeWithSelector(CosignerGuard.NotApproved.selector, txHash));
    }

    function test_scheduleDisableTimestampOverflowReverts() public {
        vm.warp(uint256(type(uint64).max) - 1 days);
        bytes memory schedule = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        _execReverts(address(guard), 0, schedule, 0, bytes("GS013"));
    }

    function test_supportsInterface() public view {
        assertTrue(guard.supportsInterface(0xe6d7a83a));
        assertTrue(guard.supportsInterface(0x01ffc9a7));
        assertFalse(guard.supportsInterface(0xffffffff));
        assertFalse(guard.supportsInterface(0x12345678));
    }

    function testFuzz_hashMatchesSafeAcrossAllFields(
        uint96 value,
        bytes memory data,
        bool isDelegate,
        uint64 safeTxGas,
        uint64 baseGas,
        uint64 gasPrice,
        address gasToken,
        address refundReceiver
    ) public {
        Enum.Operation op = isDelegate ? Enum.Operation.DelegateCall : Enum.Operation.Call;
        uint256 n = safe.nonce();
        bytes32 expected = safe.getTransactionHash(
            recipient, value, data, op, safeTxGas, baseGas, gasPrice, gasToken, payable(refundReceiver), n
        );
        // Simulate Safe having incremented nonce before calling guard.checkTransaction.
        vm.store(address(safe), bytes32(uint256(5)), bytes32(n + 1));

        vm.prank(address(safe));
        vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, expected));
        guard.checkTransaction(
            recipient, value, data, uint8(op), safeTxGas, baseGas, gasPrice, gasToken, payable(refundReceiver), "", address(this)
        );

        _approve(expected, cosignerKey);
        vm.prank(address(safe));
        guard.checkTransaction(
            recipient, value, data, uint8(op), safeTxGas, baseGas, gasPrice, gasToken, payable(refundReceiver), "", address(this)
        );
    }

    function test_cancelExitNeedsApproval() public {
        _exec(address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0);
        bytes memory cancel = abi.encodeCall(CosignerGuard.cancelDisable, ());
        _execReverts(address(guard), 0, cancel, 0, "");
        _approve(_hash(address(guard), 0, cancel, 0), cosignerKey);
        _exec(address(guard), 0, cancel, 0);
        assertEq(guard.config(address(safe)).disableAt, 0);
        vm.warp(block.timestamp + 8 days);
        assertTrue(guard.enforcing(address(safe)));
    }

    function test_inertForSafesThatNeverSetUp() public view {
        assertFalse(guard.enforcing(address(0x1234)));
    }

    function testFuzz_onlyTheApprovedPayloadExecutes(uint96 approvedValue, uint96 otherValue) public {
        approvedValue = uint96(bound(approvedValue, 0, 50 ether));
        otherValue = uint96(bound(otherValue, 0, 50 ether));
        vm.assume(approvedValue != otherValue);
        _approve(_hash(recipient, approvedValue, "", 0), cosignerKey);
        _execReverts(recipient, otherValue, "", 0, "");
        assertTrue(_exec(recipient, approvedValue, "", 0));
    }

    // ------------------------------------------------------------------ simulation helper

    function test_simHelperReportsBalanceChanges() public {
        Token token = new Token();
        token.mint(address(safe), 1000);

        // What the co-signer does with eth_call state overrides: inject the helper, make it the
        // sole required signer, and remove the guard, all for the simulation only.
        address helper = address(0xC051617E);
        vm.etch(helper, type(SimHelper).runtimeCode);
        vm.store(address(safe), bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(address(safe), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        vm.store(address(safe), 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8, bytes32(0));

        bytes memory inner = abi.encodeCall(Token.transfer, (recipient, 400));
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(helper))), bytes32(0), uint8(1));
        bytes memory execData = abi.encodeCall(
            Safe.execTransaction,
            (address(token), 0, inner, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sig)
        );
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        (bool ok,, int256[] memory deltas) = SimHelper(helper).run(address(safe), execData, tokens);
        assertTrue(ok);
        assertEq(deltas[0], 0);
        assertEq(deltas[1], -400);

        // A failing inner call is reported, not thrown.
        bytes memory tooMuch = abi.encodeCall(Token.transfer, (recipient, 5000));
        execData = abi.encodeCall(
            Safe.execTransaction,
            (address(token), 0, tooMuch, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sig)
        );
        (ok,,) = SimHelper(helper).run(address(safe), execData, tokens);
        assertFalse(ok);
    }

    function test_simHelperHandlesLargeBalancesWithoutOverflow() public {
        Token token = new Token();
        token.mint(address(safe), type(uint256).max - 100);

        address helper = address(0xC051617E);
        vm.etch(helper, type(SimHelper).runtimeCode);
        vm.store(address(safe), bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(address(safe), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        vm.store(address(safe), 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8, bytes32(0));

        bytes memory inner = abi.encodeCall(Token.transfer, (recipient, 400));
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(helper))), bytes32(0), uint8(1));
        bytes memory execData = abi.encodeCall(
            Safe.execTransaction,
            (address(token), 0, inner, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sig)
        );
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        (bool ok,, int256[] memory deltas) = SimHelper(helper).run(address(safe), execData, tokens);
        assertTrue(ok);
        assertEq(deltas[1], -400);
    }

    function test_safeL2EnforcesApprovalsAndExemptExit() public {
        Safe l2Safe;
        {
            SafeL2 singletonL2 = new SafeL2();
            SafeProxyFactory factory = new SafeProxyFactory();
            bytes memory init = abi.encodeCall(
                Safe.setup, (owners, 2, address(0), "", address(0), address(0), 0, payable(address(0)))
            );
            l2Safe = Safe(payable(address(factory.createProxyWithNonce(address(singletonL2), init, 2))));
            vm.deal(address(l2Safe), 10 ether);
        }

        // Configure and install guard on SafeL2 (as used on Base and Arbitrum).
        {
            bytes memory setupData = abi.encodeCall(CosignerGuard.setup, (cosigner, POLICY, 3 days));
            bytes32 hSetup = l2Safe.getTransactionHash(
                address(guard), 0, setupData, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), l2Safe.nonce()
            );
            assertTrue(
                l2Safe.execTransaction(
                    address(guard), 0, setupData, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ownerSigs(hSetup)
                )
            );
        }
        {
            bytes memory setGuardData = abi.encodeWithSignature("setGuard(address)", address(guard));
            bytes32 hGuard = l2Safe.getTransactionHash(
                address(l2Safe), 0, setGuardData, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), l2Safe.nonce()
            );
            assertTrue(
                l2Safe.execTransaction(
                    address(l2Safe), 0, setGuardData, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ownerSigs(hGuard)
                )
            );
        }

        // Unapproved transfer reverts with NotApproved, then succeeds once approved.
        {
            bytes32 hPay = l2Safe.getTransactionHash(
                recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), l2Safe.nonce()
            );
            bytes memory paySigs = _ownerSigs(hPay);
            vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, hPay));
            l2Safe.execTransaction(
                recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), paySigs
            );

            {
                uint64 until = uint64(block.timestamp + 1 hours);
                bytes32 digest = guard.approvalDigest(address(l2Safe), hPay, until, guard.generation(address(l2Safe)));
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, digest);
                guard.approve(address(l2Safe), hPay, until, abi.encodePacked(r, s, v));
            }
            assertTrue(
                l2Safe.execTransaction(
                    recipient, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), paySigs
                )
            );
        }

        // Exempt scheduleDisable succeeds without co-signer approval.
        {
            bytes memory sched = abi.encodeCall(CosignerGuard.scheduleDisable, ());
            bytes32 hSched = l2Safe.getTransactionHash(
                address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), l2Safe.nonce()
            );
            assertTrue(
                l2Safe.execTransaction(
                    address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ownerSigs(hSched)
                )
            );
            assertEq(guard.config(address(l2Safe)).disableAt, block.timestamp + 3 days);
        }
    }
}
