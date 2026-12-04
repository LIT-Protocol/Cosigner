// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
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

    function _approveUntil(bytes32 txHash, uint256 key, uint64 until) internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, guard.approvalDigest(address(safe), txHash, until));
        guard.approve(address(safe), txHash, until, abi.encodePacked(r, s, v));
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
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, guard.approvalDigest(address(safe), txHash, until));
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
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKeys[0], guard.approvalDigest(address(safe), txHash, UNTIL));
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
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, guard.approvalDigest(address(safe), txHash, UNTIL));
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
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKey, guard.approvalDigest(other, txHash, UNTIL));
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
        _execReverts(address(guard), 0, schedule, 0, bytes("GS013"));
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
}
