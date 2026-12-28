// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeL2} from "safe-smart-account/contracts/SafeL2.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {CompatibilityFallbackHandler} from "safe-smart-account/contracts/handler/CompatibilityFallbackHandler.sol";
import {MultiSendCallOnly} from "safe-smart-account/contracts/libraries/MultiSendCallOnly.sol";
import {SimulateTxAccessor} from "safe-smart-account/contracts/accessors/SimulateTxAccessor.sol";
import {Enum} from "safe-smart-account/contracts/common/Enum.sol";
import {CosignerGuard} from "../src/CosignerGuard.sol";
import {SignatureGate, IEnforcing} from "../src/SignatureGate.sol";
import {PreflightHelper} from "../src/PreflightHelper.sol";

interface I1271Fail {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

interface ISafeCallbacks {
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4);
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external returns (bytes4);
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        returns (bytes4);
    function supportsInterface(bytes4) external view returns (bool);
    function simulate(address, bytes calldata) external returns (bytes memory);
}

/// @notice Minimal EIP-1271 contract wallet owner to test Safe v=0 contract signatures.
contract ContractOwner {
    address public immutable SIGNER;

    constructor(address signer) {
        SIGNER = signer;
    }

    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        bytes32 digest = keccak256(data);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        require(ecrecover(digest, v, r, s) == SIGNER, "bad signer");
        return 0x20c13b0b;
    }
}

/// @notice Minimal ERC-721 and ERC-1155 sender to test Safe receiving NFTs through SignatureGate.
contract MockNFTs {
    function safeSend721(address to, uint256 id) external {
        bytes4 ret = ISafeCallbacks(to).onERC721Received(msg.sender, msg.sender, id, "");
        require(ret == 0x150b7a02, "721 rejected");
    }

    function safeSend1155(address to, uint256 id, uint256 amount) external {
        bytes4 ret = ISafeCallbacks(to).onERC1155Received(msg.sender, msg.sender, id, amount, "");
        require(ret == 0xf23a6e61, "1155 rejected");
    }

    function safeSend1155Batch(address to) external {
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amounts = new uint256[](2);
        ids[0] = 1;
        ids[1] = 2;
        amounts[0] = 10;
        amounts[1] = 20;
        bytes4 ret = ISafeCallbacks(to).onERC1155BatchReceived(msg.sender, msg.sender, ids, amounts, "");
        require(ret == 0xbc197c81, "1155 batch rejected");
    }
}

/// @title SafeFailureModesTest
/// @notice Exhaustive offline failure-mode tests against real Safe 1.4.1 & SafeL2 contracts:
///         all 4 Safe signature formats (ECDSA, eth_sign, approveHash, EIP-1271 contract owner),
///         nested Safe owners, MultiSendCallOnly install/remove batches, PreflightHelper verification,
///         SignatureGate callbacks & Safe simulation, zero-balance exit, dead co-signer exit, and
///         malformed scheduleDisable protection.
contract SafeFailureModesTest is Test {
    Safe singleton;
    SafeL2 singletonL2;
    SafeProxyFactory factory;
    CompatibilityFallbackHandler stock;
    MultiSendCallOnly multiSend;
    CosignerGuard guard;
    SignatureGate gate;
    PreflightHelper preflight;

    uint256 constant KEY1 = 0x1001;
    uint256 constant KEY2 = 0x2002;
    uint256 constant KEY3 = 0x3003;
    uint256 constant COSIGNER_KEY = 0xC051;
    bytes32 constant POLICY = keccak256("policy-v1");
    uint256 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 private constant FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    function setUp() public {
        vm.warp(1_750_000_000);
        singleton = new Safe();
        singletonL2 = new SafeL2();
        factory = new SafeProxyFactory();
        stock = new CompatibilityFallbackHandler();
        multiSend = new MultiSendCallOnly();
        guard = new CosignerGuard();
        gate = new SignatureGate(IEnforcing(address(guard)), address(stock));
        preflight = new PreflightHelper();
    }

    function _deploySafe(bool l2, address[] memory _owners, uint256 threshold, address handler, uint256 salt)
        internal
        returns (Safe)
    {
        bytes memory init = abi.encodeCall(
            Safe.setup, (_owners, threshold, address(0), "", handler, address(0), 0, payable(address(0)))
        );
        return Safe(
            payable(address(factory.createProxyWithNonce(l2 ? address(singletonL2) : address(singleton), init, salt)))
        );
    }

    function _packMultiSend(address[] memory targets, bytes[] memory datas) internal pure returns (bytes memory) {
        bytes memory packed;
        for (uint256 i = 0; i < targets.length; i++) {
            packed = abi.encodePacked(packed, uint8(0), targets[i], uint256(0), datas[i].length, datas[i]);
        }
        return abi.encodeCall(MultiSendCallOnly.multiSend, (packed));
    }

    function _approve(Safe s, bytes32 txHash, uint256 key) internal {
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes32 digest = guard.approvalDigest(address(s), txHash, until, guard.generation(address(s)));
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(key, digest);
        guard.approve(address(s), txHash, until, abi.encodePacked(r, s_, v));
    }

    function _ecdsaSig(uint256 key, bytes32 txHash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, txHash);
        return abi.encodePacked(r, s, v);
    }

    function _ethSignSig(uint256 key, bytes32 txHash) internal pure returns (bytes memory) {
        bytes32 prefixed = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", txHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, prefixed);
        return abi.encodePacked(r, s, uint8(v + 4));
    }

    function _preApprovedSig(address ownerAddr) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(uint256(uint160(ownerAddr))), bytes32(0), uint8(1));
    }

    struct TxCall {
        Safe s;
        address to;
        uint256 value;
        bytes data;
        Enum.Operation op;
    }

    function _txHash(TxCall memory c) internal view returns (bytes32) {
        uint256 n = c.s.nonce();
        return c.s.getTransactionHash(c.to, c.value, c.data, c.op, 0, 0, 0, address(0), payable(address(0)), n);
    }

    function _execWithSig(TxCall memory c, bytes memory sig) internal returns (bool) {
        return c.s.execTransaction(c.to, c.value, c.data, c.op, 0, 0, 0, address(0), payable(address(0)), sig);
    }

    function _execKey(Safe s, uint256 key, address to, uint256 value, bytes memory data, Enum.Operation op)
        internal
        returns (bool)
    {
        TxCall memory c = TxCall(s, to, value, data, op);
        return _execWithSig(c, _ecdsaSig(key, _txHash(c)));
    }

    function _execPreApproved(Safe s, address ownerAddr, address to, uint256 value, bytes memory data)
        internal
        returns (bool)
    {
        return _execWithSig(TxCall(s, to, value, data, Enum.Operation.Call), _preApprovedSig(ownerAddr));
    }

    // ------------------------------------------------------------------ 1. All 4 Safe signature types

    function test_allFourSafeSignatureModesWorkWithGuardAndExit() public {
        // Test ECDSA (v=27/28), eth_sign (v=31/32), approveHash (v=1), and EIP-1271 contract owner (v=0).
        ContractOwner contractOwner = new ContractOwner(vm.addr(KEY3));
        address[] memory _owners = new address[](3);
        _owners[0] = vm.addr(KEY1);
        _owners[1] = vm.addr(KEY2);
        _owners[2] = address(contractOwner);
        Safe s = _deploySafe(false, _owners, 1, address(stock), 10);
        vm.deal(address(s), 5 ether);

        // Install via MultiSendCallOnly (same batch plans.ts builds).
        {
            address[] memory targets = new address[](3);
            bytes[] memory datas = new bytes[](3);
            targets[0] = address(s);
            datas[0] = abi.encodeWithSignature("setFallbackHandler(address)", address(gate));
            targets[1] = address(guard);
            datas[1] = abi.encodeCall(CosignerGuard.setup, (vm.addr(COSIGNER_KEY), POLICY, 1 days));
            targets[2] = address(s);
            datas[2] = abi.encodeWithSignature("setGuard(address)", address(guard));
            assertTrue(_execKey(s, KEY1, address(multiSend), 0, _packMultiSend(targets, datas), Enum.Operation.DelegateCall));
            assertTrue(guard.enforcing(address(s)));
        }

        // A. eth_sign (v=31/32) approved transfer
        {
            bytes32 hEthSign = s.getTransactionHash(
                address(0xBEEF), 0.1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), s.nonce()
            );
            _approve(s, hEthSign, COSIGNER_KEY);
            assertTrue(
                s.execTransaction(
                    address(0xBEEF),
                    0.1 ether,
                    "",
                    Enum.Operation.Call,
                    0,
                    0,
                    0,
                    address(0),
                    payable(address(0)),
                    _ethSignSig(KEY2, hEthSign)
                )
            );
        }

        // B. approveHash (v=1) approved transfer (executed by unrelated relayer)
        {
            bytes32 hApprove = s.getTransactionHash(
                address(0xBEEF), 0.1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), s.nonce()
            );
            vm.prank(vm.addr(KEY1));
            s.approveHash(hApprove);
            _approve(s, hApprove, COSIGNER_KEY);
            vm.prank(address(0x9999));
            assertTrue(_execPreApproved(s, vm.addr(KEY1), address(0xBEEF), 0.1 ether, ""));
        }

        // C. EIP-1271 contract owner (v=0) approved transfer (variable-length dynamic signature!)
        {
            bytes memory txData1271 = s.encodeTransactionData(
                address(0xBEEF), 0.1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), s.nonce()
            );
            bytes32 h1271 = keccak256(txData1271);
            _approve(s, h1271, COSIGNER_KEY);
            bytes memory innerSig = _ecdsaSig(KEY3, h1271);
            bytes memory contractSig = abi.encodePacked(
                bytes32(uint256(uint160(address(contractOwner)))),
                bytes32(uint256(65)),
                uint8(0),
                uint256(innerSig.length),
                innerSig
            );
            assertTrue(
                s.execTransaction(
                    address(0xBEEF),
                    0.1 ether,
                    "",
                    Enum.Operation.Call,
                    0,
                    0,
                    0,
                    address(0),
                    payable(address(0)),
                    contractSig
                )
            );
        }

        // D. Contract owner (v=0) can trigger scheduleDisable WITHOUT co-signer approval!
        {
            bytes memory sched = abi.encodeCall(CosignerGuard.scheduleDisable, ());
            bytes memory schedData = s.encodeTransactionData(
                address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), s.nonce()
            );
            bytes memory schedInner = _ecdsaSig(KEY3, keccak256(schedData));
            bytes memory schedContractSig = abi.encodePacked(
                bytes32(uint256(uint160(address(contractOwner)))),
                bytes32(uint256(65)),
                uint8(0),
                uint256(schedInner.length),
                schedInner
            );
            assertTrue(
                s.execTransaction(
                    address(guard),
                    0,
                    sched,
                    Enum.Operation.Call,
                    0,
                    0,
                    0,
                    address(0),
                    payable(address(0)),
                    schedContractSig
                )
            );
        }
        assertEq(guard.config(address(s)).disableAt, block.timestamp + 1 days);
    }

    // ------------------------------------------------------------------ 2. Nested Safe escape (even when BOTH Safes have Cosigner + SignatureGate)

    function test_nestedSafeEscapesEvenWhenBothSafesUseCosignerAndLitIsDead() public {
        address deadCosigner = address(0xDEAD0001);
        address[] memory o1 = new address[](1);
        o1[0] = vm.addr(KEY1);
        Safe ownerSafe = _deploySafe(false, o1, 1, address(stock), 20);

        address[] memory o2 = new address[](1);
        o2[0] = address(ownerSafe);
        Safe treasurySafe = _deploySafe(false, o2, 1, address(stock), 21);
        vm.deal(address(treasurySafe), 10 ether);

        // Install CosignerGuard + SignatureGate with a DEAD cosigner on BOTH ownerSafe and treasurySafe.
        assertTrue(
            _execKey(
                ownerSafe,
                KEY1,
                address(ownerSafe),
                0,
                abi.encodeWithSignature("setFallbackHandler(address)", address(gate)),
                Enum.Operation.Call
            )
        );
        assertTrue(
            _execKey(
                ownerSafe,
                KEY1,
                address(guard),
                0,
                abi.encodeCall(CosignerGuard.setup, (deadCosigner, POLICY, 1 days)),
                Enum.Operation.Call
            )
        );
        assertTrue(
            _execKey(
                ownerSafe,
                KEY1,
                address(ownerSafe),
                0,
                abi.encodeWithSignature("setGuard(address)", address(guard)),
                Enum.Operation.Call
            )
        );
        // Simulate treasurySafe already enforcing with a dead cosigner + SignatureGate when Lit goes down.
        vm.prank(address(treasurySafe));
        guard.setup(deadCosigner, POLICY, 2 days);
        vm.store(address(treasurySafe), bytes32(GUARD_SLOT), bytes32(uint256(uint160(address(guard)))));
        vm.store(address(treasurySafe), bytes32(FALLBACK_SLOT), bytes32(uint256(uint160(address(gate)))));
        assertTrue(guard.enforcing(address(ownerSafe)));
        assertTrue(guard.enforcing(address(treasurySafe)));

        // Step 1: Exit ownerSafe (1 day) without co-signer.
        bytes memory sched = abi.encodeCall(CosignerGuard.scheduleDisable, ());
        assertTrue(_execKey(ownerSafe, KEY1, address(guard), 0, sched, Enum.Operation.Call));
        vm.warp(block.timestamp + 1 days);
        assertFalse(guard.enforcing(address(ownerSafe)));

        // Step 2: Now ownerSafe is free and can call treasurySafe.approveHash(schedHash) to exit treasurySafe (2 days)!
        bytes32 treasurySchedHash = treasurySafe.getTransactionHash(
            address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), treasurySafe.nonce()
        );
        assertTrue(
            _execKey(
                ownerSafe, KEY1, address(treasurySafe), 0, abi.encodeCall(Safe.approveHash, (treasurySchedHash)), Enum.Operation.Call
            )
        );
        assertTrue(_execPreApproved(treasurySafe, address(ownerSafe), address(guard), 0, sched));
        vm.warp(block.timestamp + 2 days);
        assertFalse(guard.enforcing(address(treasurySafe)));

        // Step 3: treasurySafe can now remove its guard and transfer funds freely!
        bytes32 rescueHash = treasurySafe.getTransactionHash(
            address(0xCAFE), 5 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), treasurySafe.nonce()
        );
        assertTrue(
            _execKey(
                ownerSafe, KEY1, address(treasurySafe), 0, abi.encodeCall(Safe.approveHash, (rescueHash)), Enum.Operation.Call
            )
        );
        assertTrue(_execPreApproved(treasurySafe, address(ownerSafe), address(0xCAFE), 5 ether, ""));
        assertEq(address(0xCAFE).balance, 5 ether);
    }

    // ------------------------------------------------------------------ 3. SignatureGate callbacks & Safe simulate()

    function test_signatureGatePreservesNftCallbacksAndSafeSimulate() public {
        address[] memory _owners = new address[](1);
        _owners[0] = vm.addr(KEY1);
        Safe s = _deploySafe(false, _owners, 1, address(stock), 30);
        MockNFTs nfts = new MockNFTs();
        SimulateTxAccessor accessor = new SimulateTxAccessor();

        // Install gate + guard.
        address[] memory targets = new address[](3);
        bytes[] memory datas = new bytes[](3);
        targets[0] = address(s);
        datas[0] = abi.encodeWithSignature("setFallbackHandler(address)", address(gate));
        targets[1] = address(guard);
        datas[1] = abi.encodeCall(CosignerGuard.setup, (vm.addr(COSIGNER_KEY), POLICY, 1 days));
        targets[2] = address(s);
        datas[2] = abi.encodeWithSignature("setGuard(address)", address(guard));
        bytes memory batch = _packMultiSend(targets, datas);
        bytes32 h = s.getTransactionHash(
            address(multiSend), 0, batch, Enum.Operation.DelegateCall, 0, 0, 0, address(0), payable(address(0)), 0
        );
        assertTrue(
            s.execTransaction(
                address(multiSend),
                0,
                batch,
                Enum.Operation.DelegateCall,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                _ecdsaSig(KEY1, h)
            )
        );

        // ERC-721, ERC-1155 single & batch callbacks all succeed while enforcing.
        nfts.safeSend721(address(s), 42);
        nfts.safeSend1155(address(s), 7, 100);
        nfts.safeSend1155Batch(address(s));

        // ERC-165 supportsInterface forwards to CompatibilityFallbackHandler.
        assertTrue(ISafeCallbacks(address(s)).supportsInterface(0x150b7a02)); // ERC721TokenReceiver
        assertTrue(ISafeCallbacks(address(s)).supportsInterface(0x4e2312e0)); // ERC1155TokenReceiver

        // Safe{Wallet} simulation via CompatibilityFallbackHandler.simulate(SimulateTxAccessor, ...) still works!
        bytes memory simCall = abi.encodeCall(
            SimulateTxAccessor.simulate, (address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), Enum.Operation.Call)
        );
        bytes memory simResult = ISafeCallbacks(address(s)).simulate(address(accessor), simCall);
        (uint256 gasUsed, bool success,) = abi.decode(simResult, (uint256, bool, bytes));
        assertTrue(success);
        assertGt(gasUsed, 0);

        // Meanwhile EIP-1271 is blocked while enforcing.
        assertEq(I1271Fail(address(s)).isValidSignature(keccak256("permit"), ""), bytes4(0xffffffff));
    }

    // ------------------------------------------------------------------ 4. PreflightHelper end-to-end verification

    function test_preflightHelperPassesValidInstallExitRemoveAndCatchesBrokenConfigs() public {
        address[] memory _owners = new address[](1);
        _owners[0] = vm.addr(KEY1);
        Safe s = _deploySafe(true, _owners, 1, address(stock), 40);

        address helper = address(0x00000000000000000000000000000000C0519Aef);
        vm.etch(helper, type(PreflightHelper).runtimeCode);

        bytes memory installBatch;
        {
            address[] memory targets = new address[](3);
            bytes[] memory datas = new bytes[](3);
            targets[0] = address(s);
            datas[0] = abi.encodeWithSignature("setFallbackHandler(address)", address(gate));
            targets[1] = address(guard);
            datas[1] = abi.encodeCall(CosignerGuard.setup, (vm.addr(COSIGNER_KEY), POLICY, 7 days));
            targets[2] = address(s);
            datas[2] = abi.encodeWithSignature("setGuard(address)", address(guard));
            installBatch = _packMultiSend(targets, datas);
        }

        uint256 snap = vm.snapshotState();
        {
            vm.store(address(s), bytes32(uint256(4)), bytes32(uint256(1)));
            vm.store(address(s), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
            (bool ok, string memory reason) = PreflightHelper(helper).verifyEnable(
                PreflightHelper.EnableCheck({
                    safe: address(s),
                    guard: address(guard),
                    expectedCosigner: vm.addr(COSIGNER_KEY),
                    expectedPolicyHash: POLICY,
                    expectedExitDelay: 7 days,
                    expectedFallbackHandler: address(gate),
                    installTo: address(multiSend),
                    installData: installBatch,
                    installOperation: 1
                })
            );
            assertTrue(ok, reason);
        }

        // Catch wrong policy hash.
        vm.revertToState(snap);
        {
            vm.store(address(s), bytes32(uint256(4)), bytes32(uint256(1)));
            vm.store(address(s), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
            (bool badOk, string memory badReason) = PreflightHelper(helper).verifyEnable(
                PreflightHelper.EnableCheck({
                    safe: address(s),
                    guard: address(guard),
                    expectedCosigner: vm.addr(COSIGNER_KEY),
                    expectedPolicyHash: keccak256("wrong-policy"),
                    expectedExitDelay: 7 days,
                    expectedFallbackHandler: address(gate),
                    installTo: address(multiSend),
                    installData: installBatch,
                    installOperation: 1
                })
            );
            assertFalse(badOk);
            assertEq(badReason, "guard policy hash mismatch");
        }

        // Execute install for real, test verifyExit, warp past exitDelay, and test verifyRemove.
        vm.revertToState(snap);
        assertTrue(_execKey(s, KEY1, address(multiSend), 0, installBatch, Enum.Operation.DelegateCall));

        {
            uint256 snapInstalled = vm.snapshotState();
            vm.store(address(s), bytes32(uint256(4)), bytes32(uint256(1)));
            vm.store(address(s), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
            (bool exitOk, string memory exitReason) = PreflightHelper(helper).verifyExit(address(s), address(guard));
            assertTrue(exitOk, exitReason);
            vm.revertToState(snapInstalled);
        }

        assertTrue(_execKey(s, KEY1, address(guard), 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), Enum.Operation.Call));
        vm.warp(block.timestamp + 7 days);

        {
            address[] memory rTargets = new address[](3);
            bytes[] memory rDatas = new bytes[](3);
            rTargets[0] = address(s);
            rDatas[0] = abi.encodeWithSignature("setGuard(address)", address(0));
            rTargets[1] = address(guard);
            rDatas[1] = abi.encodeCall(CosignerGuard.disable, ());
            rTargets[2] = address(s);
            rDatas[2] = abi.encodeWithSignature("setFallbackHandler(address)", address(stock));
            bytes memory removeBatch = _packMultiSend(rTargets, rDatas);

            vm.store(address(s), bytes32(uint256(4)), bytes32(uint256(1)));
            vm.store(address(s), keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
            (bool remOk, string memory remReason) =
                PreflightHelper(helper).verifyRemove(address(s), address(guard), address(multiSend), removeBatch, 1, address(stock));
            assertTrue(remOk, remReason);
        }
    }

    // ------------------------------------------------------------------ 5. Zero-ETH Safe & malformed scheduleDisable

    function test_zeroBalanceSafeExitsAndMalformedScheduleDisableDoesNotBurnNonce() public {
        address[] memory _owners = new address[](1);
        _owners[0] = vm.addr(KEY1);
        Safe s = _deploySafe(false, _owners, 1, address(0), 50);
        assertEq(address(s).balance, 0);

        // Install with a dead cosigner key nobody owns.
        {
            bytes memory setupCall = abi.encodeCall(CosignerGuard.setup, (address(0xDEAD), POLICY, 1 days));
            bytes32 h0 = s.getTransactionHash(
                address(guard), 0, setupCall, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 0
            );
            assertTrue(
                s.execTransaction(
                    address(guard), 0, setupCall, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ecdsaSig(KEY1, h0)
                )
            );
            bytes memory setG = abi.encodeWithSignature("setGuard(address)", address(guard));
            bytes32 h1 = s.getTransactionHash(
                address(s), 0, setG, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 1
            );
            assertTrue(
                s.execTransaction(
                    address(s), 0, setG, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ecdsaSig(KEY1, h1)
                )
            );
        }

        // 1. Wrapping scheduleDisable in MultiSendCallOnly is NOT exempt (must revert without advancing nonce).
        {
            address[] memory t = new address[](1);
            bytes[] memory d = new bytes[](1);
            t[0] = address(guard);
            d[0] = abi.encodeCall(CosignerGuard.scheduleDisable, ());
            bytes memory wrapped = _packMultiSend(t, d);
            bytes32 hWrapped = s.getTransactionHash(
                address(multiSend), 0, wrapped, Enum.Operation.DelegateCall, 0, 0, 0, address(0), payable(address(0)), 2
            );
            vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, hWrapped));
            s.execTransaction(
                address(multiSend),
                0,
                wrapped,
                Enum.Operation.DelegateCall,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                _ecdsaSig(KEY1, hWrapped)
            );
            assertEq(s.nonce(), 2);
        }

        // 2. Trailing bytes on scheduleDisable are NOT exempt.
        {
            bytes memory trailing = abi.encodePacked(CosignerGuard.scheduleDisable.selector, bytes32(0));
            bytes32 hTrail = s.getTransactionHash(
                address(guard), 0, trailing, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 2
            );
            vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, hTrail));
            s.execTransaction(
                address(guard), 0, trailing, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ecdsaSig(KEY1, hTrail)
            );
            assertEq(s.nonce(), 2);
        }

        // 3. Plain direct scheduleDisable succeeds even when Safe has 0 ETH (relayer/owner pays gas).
        {
            bytes memory sched = abi.encodeCall(CosignerGuard.scheduleDisable, ());
            bytes32 hSched = s.getTransactionHash(
                address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 2
            );
            assertTrue(
                s.execTransaction(
                    address(guard), 0, sched, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ecdsaSig(KEY1, hSched)
                )
            );
        }
        vm.warp(block.timestamp + 1 days);
        {
            bytes memory removeG = abi.encodeWithSignature("setGuard(address)", address(0));
            bytes32 hRem = s.getTransactionHash(
                address(s), 0, removeG, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 3
            );
            assertTrue(
                s.execTransaction(
                    address(s), 0, removeG, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _ecdsaSig(KEY1, hRem)
                )
            );
        }
        assertFalse(guard.enforcing(address(s)));
    }
}
