// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {CosignerGuard} from "../../src/CosignerGuard.sol";
import {SimHelper} from "../../src/SimHelper.sol";
import {PreflightHelper} from "../../src/PreflightHelper.sol";

interface IRealSafe {
    function VERSION() external view returns (string memory);
    function nonce() external view returns (uint256);
    function domainSeparator() external view returns (bytes32);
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
    function setup(
        address[] calldata _owners,
        uint256 _threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
}

interface IRealFactory {
    function createProxyWithNonce(address singleton, bytes calldata initializer, uint256 saltNonce)
        external
        returns (address);
}

interface IRealGate {
    function GUARD() external view returns (address);
    function INNER() external view returns (address);
}

interface IRealLegacyGuard {
    function setup(address cosigner, bytes32 policyHash, uint32 exitDelay) external;
    function scheduleDisable() external;
    function enforcing(address safe) external view returns (bool);
}

interface IRealFallback {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
    function getMessageHashForSafe(address safe, bytes calldata message) external view returns (bytes32);
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4);
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external returns (bytes4);
    function getModules() external view returns (address[] memory);
    function simulate(address targetContract, bytes calldata calldataPayload) external returns (bytes memory);
}

/// @title RealSafeForkTest
/// @notice End-to-end fork tests against the ACTUAL deployed CosignerGuard, SignatureGate,
///         MultiSendCallOnly, and ALL 8 official Safe 1.3.0 / 1.4.1 / 1.5.0 singletons (plus
///         Safe 1.1.1 / 1.2.0 and LEGACY_GUARD) on Ethereum, Base, and Arbitrum.
contract RealSafeForkTest is Test {
    address constant DEPLOYED_GUARD = 0x77327B3D2d5e8Dc059f103C2f87bBA277AF563c6;
    address constant LEGACY_GUARD = 0xCD693Eb5E7d3A6303b3CabBBFe191B26081B5B84;
    address constant LEGACY_GUARD_V2 = 0x95F651DFCc1037bfd1F63fF9D0229B88CA8f5167;
    address constant LEGACY_GUARD_V3 = 0x72F6B6b2388be86137012D7e51B97294bda87490;
    address constant GATE_141_V2 = 0x8148CD2c6802539b508B7bC625928Cb0dC46da30;
    address constant GATE_141_V3 = 0xd72d5926d863e68F6A8A30BC16b366028f9C78A4;

    // Official SafeProxyFactories
    address constant FACTORY_130 = 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2;
    address constant FACTORY_141 = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address constant FACTORY_150 = 0x14F2982D601c9458F93bd70B218933A6f8165e7b;

    // Official MultiSendCallOnly deployments
    address constant MULTISEND_130 = 0x40A2aCCbd92BCA938b02010E17A5b8929b49130D;
    address constant MULTISEND_141 = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;
    address constant MULTISEND_150 = 0xA83c336B20401Af773B6219BA5027174338D1836;

    // Official CompatibilityFallbackHandlers & their deployed SignatureGates
    address constant HANDLER_130_CANON = 0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4;
    address constant HANDLER_130_EIP155 = 0x017062a1dE2FE6b99BE3d9d37841FeD19F573804;
    address constant HANDLER_141 = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    address constant HANDLER_150 = 0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4;

    address constant GATE_130_CANON = 0x94d31BA31bC1d0C4be30AfaBFb931B940938331e;
    address constant GATE_130_EIP155 = 0xca11D1C6ce621C1B430F2DBe8e978dc4034819F5;
    address constant GATE_141 = 0xD2C26A7f6F3F2c40c2f537891F64ed8f641E9306;

    // Official SimulateTxAccessor (1.3.0 & 1.4.1)
    address constant SIM_ACCESSOR_130 = 0x59AD6735bCd8152B84860Cb256dD9e96b85F69Da;
    address constant SIM_ACCESSOR_141 = 0x3d4BA2E0884aa488718476ca2FB8Efc291A46199;

    // Official Safe singletons
    address constant SAFE_111 = 0x34CfAC646f301356fAa8B21e94227e3583Fe3F5F;
    address constant SAFE_120 = 0x6851D6fDFAfD08c0295C392436245E5bc78B0185;
    address constant SAFE_130_CANON = 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552;
    address constant SAFE_130_EIP155 = 0x69f4D1788e39c87893C980c06EdF4b7f686e2938;
    address constant SAFE_130_L2_CANON = 0x3E5c63644E683549055b9Be8653de26E0B4CD36E;
    address constant SAFE_130_L2_EIP155 = 0xfb1bffC9d739B8D520DaF37dF666da4C687191EA;
    address constant SAFE_141 = 0x41675C099F32341bf84BFc5382aF534df5C7461a;
    address constant SAFE_141_L2 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant SAFE_150 = 0xFf51A5898e281Db6DfC7855790607438dF2ca44b;
    address constant SAFE_150_L2 = 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e;

    uint256 constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 constant FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    uint256 constant OWNER1_KEY = 0xA11CE;
    uint256 constant OWNER2_KEY = 0xB0B01;
    uint256 constant COSIGNER_KEY = 0xC051617E;
    bytes32 constant POLICY = keccak256("real-safe-fork-policy");

    struct SafeSpec {
        string label;
        address factory;
        address singleton;
        address fallbackHandler;
        address expectedGate;
        address multiSend;
        address simAccessor;
    }

    function _ethRpc() internal view returns (string memory) {
        string memory v = vm.envOr("ETH_RPC_URL", string(""));
        return bytes(v).length > 0 ? v : "https://ethereum-rpc.publicnode.com";
    }

    function _baseRpc() internal view returns (string memory) {
        string memory v = vm.envOr("BASE_RPC_URL", string(""));
        return bytes(v).length > 0 ? v : "https://base-rpc.publicnode.com";
    }

    function _arbRpc() internal view returns (string memory) {
        string memory v = vm.envOr("ARB_RPC_URL", string(""));
        return bytes(v).length > 0 ? v : "https://arb1.arbitrum.io/rpc";
    }

    function _sortedOwners() internal pure returns (address[] memory owners, uint256[] memory keys) {
        owners = new address[](2);
        keys = new uint256[](2);
        address a = vm.addr(OWNER1_KEY);
        address b = vm.addr(OWNER2_KEY);
        if (a < b) {
            owners[0] = a;
            owners[1] = b;
            keys[0] = OWNER1_KEY;
            keys[1] = OWNER2_KEY;
        } else {
            owners[0] = b;
            owners[1] = a;
            keys[0] = OWNER2_KEY;
            keys[1] = OWNER1_KEY;
        }
    }

    function _signBoth(bytes32 digest) internal pure returns (bytes memory) {
        (, uint256[] memory keys) = _sortedOwners();
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(keys[0], digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(keys[1], digest);
        return abi.encodePacked(r1, s1, v1, r2, s2, v2);
    }

    function _packMultiSend(address[] memory targets, bytes[] memory datas) internal pure returns (bytes memory) {
        bytes memory packed;
        for (uint256 i = 0; i < targets.length; i++) {
            packed = abi.encodePacked(packed, uint8(0), targets[i], uint256(0), datas[i].length, datas[i]);
        }
        return abi.encodeWithSignature("multiSend(bytes)", packed);
    }

    function _slotAddr(address safe, uint256 slot) internal view returns (address) {
        bytes memory raw = IRealSafe(safe).getStorageAt(slot, 1);
        return address(uint160(uint256(bytes32(raw))));
    }

    function _txHash(address safe, address to, uint256 value, bytes memory data, uint8 op) internal view returns (bytes32) {
        uint256 n = IRealSafe(safe).nonce();
        return IRealSafe(safe).getTransactionHash(to, value, data, op, 0, 0, 0, address(0), address(0), n);
    }

    function _execBoth(address safe, address to, uint256 value, bytes memory data, uint8 op) internal returns (bool) {
        bytes memory sigs = _signBoth(_txHash(safe, to, value, data, op));
        return IRealSafe(safe).execTransaction(to, value, data, op, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    function _verifyChainDeployments() internal view {
        // Deployed CosignerGuard must match local compiled runtime bytecode byte-for-byte.
        assertEq(keccak256(DEPLOYED_GUARD.code), keccak256(type(CosignerGuard).runtimeCode), "guard bytecode drift");
        assertTrue(CosignerGuard(DEPLOYED_GUARD).supportsInterface(0xe6d7a83a));
        assertEq(CosignerGuard(DEPLOYED_GUARD).MIN_EXIT_DELAY(), 1 days);
        assertEq(CosignerGuard(DEPLOYED_GUARD).MAX_EXIT_DELAY(), 30 days);

        // All 3 SignatureGates must be deployed and wired to DEPLOYED_GUARD and the exact stock handler.
        address[3] memory gates = [GATE_130_CANON, GATE_130_EIP155, GATE_141];
        address[3] memory inners = [HANDLER_130_CANON, HANDLER_130_EIP155, HANDLER_141];
        for (uint256 i = 0; i < 3; i++) {
            assertGt(gates[i].code.length, 0, "missing SignatureGate");
            assertEq(IRealGate(gates[i]).GUARD(), DEPLOYED_GUARD, "gate GUARD mismatch");
            assertEq(IRealGate(gates[i]).INNER(), inners[i], "gate INNER mismatch");
        }
    }

    function _buildInstallBatch(address safe, SafeSpec memory spec, address cosigner, uint32 exitDelay)
        internal
        pure
        returns (bytes memory)
    {
        uint256 count = spec.expectedGate != address(0) ? 3 : 2;
        address[] memory targets = new address[](count);
        bytes[] memory datas = new bytes[](count);
        uint256 idx = 0;
        if (spec.expectedGate != address(0)) {
            targets[idx] = safe;
            datas[idx] = abi.encodeWithSignature("setFallbackHandler(address)", spec.expectedGate);
            idx++;
        }
        targets[idx] = DEPLOYED_GUARD;
        datas[idx] = abi.encodeCall(CosignerGuard.setup, (cosigner, POLICY, exitDelay));
        idx++;
        targets[idx] = safe;
        datas[idx] = abi.encodeWithSignature("setGuard(address)", DEPLOYED_GUARD);
        return _packMultiSend(targets, datas);
    }

    function _buildRemoveBatch(address safe, SafeSpec memory spec) internal pure returns (bytes memory) {
        uint256 count = spec.expectedGate != address(0) ? 3 : 2;
        address[] memory targets = new address[](count);
        bytes[] memory datas = new bytes[](count);
        targets[0] = safe;
        datas[0] = abi.encodeWithSignature("setGuard(address)", address(0));
        targets[1] = DEPLOYED_GUARD;
        datas[1] = abi.encodeCall(CosignerGuard.disable, ());
        if (spec.expectedGate != address(0)) {
            targets[2] = safe;
            datas[2] = abi.encodeWithSignature("setFallbackHandler(address)", spec.fallbackHandler);
        }
        return _packMultiSend(targets, datas);
    }

    function _checkPreflightEnable(address safe, SafeSpec memory spec, address cosigner, bytes memory installBatch) internal {
        address helper = address(0x00000000000000000000000000000000C0519Aef);
        uint256 snap = vm.snapshotState();
        vm.etch(helper, type(PreflightHelper).runtimeCode);
        vm.store(safe, bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(safe, keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        (bool ok, string memory reason) = PreflightHelper(helper).verifyEnable(
            PreflightHelper.EnableCheck({
                safe: safe,
                guard: DEPLOYED_GUARD,
                expectedCosigner: cosigner,
                expectedPolicyHash: POLICY,
                expectedExitDelay: 3 days,
                expectedFallbackHandler: spec.expectedGate,
                installTo: MULTISEND_141,
                installData: installBatch,
                installOperation: 1
            })
        );
        assertTrue(ok, string.concat(spec.label, " preflight enable: ", reason));
        vm.revertToState(snap);
    }

    function _checkSimHelper(address safe, string memory label) internal {
        uint256 snap = vm.snapshotState();
        address simHelper = address(0x00000000000000000000000000000000c0516Ee5);
        vm.etch(simHelper, type(SimHelper).runtimeCode);
        vm.store(safe, bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(safe, keccak256(abi.encode(simHelper, uint256(2))), bytes32(uint256(1)));
        vm.store(safe, bytes32(GUARD_SLOT), bytes32(0));
        bytes memory simSig = abi.encodePacked(bytes32(uint256(uint160(simHelper))), bytes32(0), uint8(1));
        bytes memory execData = abi.encodeCall(
            IRealSafe.execTransaction,
            (address(0xBEEF), 0.25 ether, "", 0, 0, 0, 0, address(0), payable(address(0)), simSig)
        );
        address[] memory tokens = new address[](0);
        (bool simOk,, int256[] memory deltas) = SimHelper(simHelper).run(safe, execData, tokens);
        assertTrue(simOk, string.concat(label, " SimHelper failed"));
        assertEq(deltas[0], -int256(0.25 ether), string.concat(label, " SimHelper delta mismatch"));
        vm.revertToState(snap);
    }

    function _checkApprovedPayment(address safe, string memory label) internal {
        bytes32 payHash = _txHash(safe, address(0xBEEF), 0.1 ether, "", 0);
        bytes memory paySigs = _signBoth(payHash);
        vm.expectRevert(abi.encodeWithSelector(CosignerGuard.NotApproved.selector, payHash));
        IRealSafe(safe).execTransaction(
            address(0xBEEF), 0.1 ether, "", 0, 0, 0, 0, address(0), payable(address(0)), paySigs
        );

        {
            uint64 until = uint64(block.timestamp + 1 hours);
            bytes32 digest = CosignerGuard(DEPLOYED_GUARD).approvalDigest(
                safe, payHash, until, CosignerGuard(DEPLOYED_GUARD).generation(safe)
            );
            (uint8 v, bytes32 r, bytes32 s_) = vm.sign(COSIGNER_KEY, digest);
            CosignerGuard(DEPLOYED_GUARD).approve(safe, payHash, until, abi.encodePacked(r, s_, v));
        }
        assertTrue(
            IRealSafe(safe).execTransaction(
                address(0xBEEF), 0.1 ether, "", 0, 0, 0, 0, address(0), payable(address(0)), paySigs
            ),
            label
        );
    }

    function _checkSignatureGateWhileEnforcing(address safe, SafeSpec memory spec, bytes32 sampleMsg)
        internal
        returns (bytes memory sampleMsgSigs)
    {
        sampleMsgSigs = _signBoth(IRealFallback(spec.fallbackHandler).getMessageHashForSafe(safe, abi.encode(sampleMsg)));
        assertEq(IRealFallback(safe).isValidSignature(sampleMsg, sampleMsgSigs), bytes4(0xffffffff), spec.label);
        assertEq(IRealFallback(safe).onERC721Received(address(this), address(this), 1, ""), bytes4(0x150b7a02), spec.label);
        assertEq(IRealFallback(safe).onERC1155Received(address(this), address(this), 1, 1, ""), bytes4(0xf23a6e61), spec.label);
        assertEq(IRealFallback(safe).getModules().length, 0, spec.label);
        if (spec.simAccessor != address(0)) {
            bytes memory simCall = abi.encodeWithSignature(
                "simulate(address,uint256,bytes,uint8)",
                DEPLOYED_GUARD,
                uint256(0),
                abi.encodeCall(CosignerGuard.scheduleDisable, ()),
                uint8(0)
            );
            bytes memory res = IRealFallback(safe).simulate(spec.simAccessor, simCall);
            (, bool simSuccess,) = abi.decode(res, (uint256, bool, bytes));
            assertTrue(simSuccess, string.concat(spec.label, " handler simulate() failed"));
        }
    }

    function _checkPreflightRemove(address safe, SafeSpec memory spec, bytes memory removeBatch) internal {
        address helper = address(0x00000000000000000000000000000000C0519Aef);
        uint256 snap = vm.snapshotState();
        vm.etch(helper, type(PreflightHelper).runtimeCode);
        vm.store(safe, bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(safe, keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        (bool remOk, string memory remReason) = PreflightHelper(helper).verifyRemove(
            safe,
            DEPLOYED_GUARD,
            MULTISEND_141,
            removeBatch,
            1,
            spec.expectedGate != address(0) ? spec.fallbackHandler : address(0)
        );
        assertTrue(remOk, string.concat(spec.label, " preflight remove: ", remReason));
        vm.revertToState(snap);
    }

    function _exerciseFullLifecycle(SafeSpec memory spec, uint256 salt) internal {
        (address[] memory owners,) = _sortedOwners();
        bytes memory init = abi.encodeCall(
            IRealSafe.setup, (owners, 2, address(0), "", spec.fallbackHandler, address(0), 0, payable(address(0)))
        );
        address safe = IRealFactory(spec.factory).createProxyWithNonce(spec.singleton, init, salt);
        vm.deal(safe, 2 ether);

        address cosigner = vm.addr(COSIGNER_KEY);
        bytes memory installBatch = _buildInstallBatch(safe, spec, cosigner, 3 days);

        // 1. Preflight enable dry-run
        _checkPreflightEnable(safe, spec, cosigner, installBatch);

        // 2. Execute install batch on the real Safe through real MultiSendCallOnly
        assertTrue(_execBoth(safe, spec.multiSend, 0, installBatch, 1), spec.label);
        assertEq(_slotAddr(safe, GUARD_SLOT), DEPLOYED_GUARD, spec.label);
        assertTrue(CosignerGuard(DEPLOYED_GUARD).enforcing(safe), spec.label);

        // 3. SimHelper state-override simulation works on THIS real Safe version
        _checkSimHelper(safe, spec.label);

        // 4. Unapproved payment reverts with exact NotApproved(safeTxHash); approved payment succeeds
        _checkApprovedPayment(safe, spec.label);

        // 5. If SignatureGate was installed, verify EIP-1271 blocked + callbacks & Safe simulate() work
        bytes32 sampleMsg = keccak256("permit");
        bytes memory sampleMsgSigs;
        if (spec.expectedGate != address(0)) {
            sampleMsgSigs = _checkSignatureGateWhileEnforcing(safe, spec, sampleMsg);
        }

        // 6. Execute scheduleDisable() WITHOUT co-signer approval
        assertTrue(_execBoth(safe, DEPLOYED_GUARD, 0, abi.encodeCall(CosignerGuard.scheduleDisable, ()), 0), spec.label);
        uint64 disableAt = CosignerGuard(DEPLOYED_GUARD).config(safe).disableAt;
        assertEq(disableAt, block.timestamp + 3 days, spec.label);

        vm.warp(disableAt - 1);
        assertTrue(CosignerGuard(DEPLOYED_GUARD).enforcing(safe), spec.label);

        vm.warp(disableAt);
        assertFalse(CosignerGuard(DEPLOYED_GUARD).enforcing(safe), spec.label);
        if (spec.expectedGate != address(0)) {
            assertEq(IRealFallback(safe).isValidSignature(sampleMsg, sampleMsgSigs), bytes4(0x1626ba7e), spec.label);
        }

        // 7. Preflight remove dry-run + execute exact remove batch through MultiSendCallOnly
        bytes memory removeBatch = _buildRemoveBatch(safe, spec);
        _checkPreflightRemove(safe, spec, removeBatch);
        assertTrue(_execBoth(safe, spec.multiSend, 0, removeBatch, 1), spec.label);
        assertEq(_slotAddr(safe, GUARD_SLOT), address(0), spec.label);
        assertEq(_slotAddr(safe, FALLBACK_SLOT), spec.fallbackHandler, spec.label);
        assertEq(CosignerGuard(DEPLOYED_GUARD).config(safe).cosigner, address(0), spec.label);

        // 8. Safe is 100% free: transfer ETH freely, AND can cleanly re-install with a new exit delay
        uint256 beforeBal = address(0xCAFE).balance;
        assertTrue(_execBoth(safe, address(0xCAFE), 0.05 ether, "", 0), spec.label);
        assertEq(address(0xCAFE).balance, beforeBal + 0.05 ether, spec.label);

        bytes memory reinstall = _buildInstallBatch(safe, spec, cosigner, 1 days);
        assertTrue(_execBoth(safe, spec.multiSend, 0, reinstall, 1), spec.label);
        assertEq(CosignerGuard(DEPLOYED_GUARD).config(safe).exitDelay, 1 days, spec.label);
    }

    function _fork(string memory rpc, string memory blockEnv) internal {
        uint256 b = vm.envOr(blockEnv, uint256(0));
        if (b > 0) vm.createSelectFork(rpc, b);
        else vm.createSelectFork(rpc);
    }

    function _allOfficialSpecs(string memory prefix) internal pure returns (SafeSpec[8] memory) {
        // PreflightHelper runs through MULTISEND_141 (matching production preflight.ts), while
        // actual Safe execution uses each Safe version's own MultiSendCallOnly (1.3.0 / 1.4.1 / 1.5.0),
        // matching Safe{Wallet} Transaction Builder behavior.
        return [
            SafeSpec(string.concat(prefix, "-1.3.0-canon"), FACTORY_130, SAFE_130_CANON, HANDLER_130_CANON, GATE_130_CANON, MULTISEND_130, SIM_ACCESSOR_130),
            SafeSpec(string.concat(prefix, "-1.3.0-eip155"), FACTORY_130, SAFE_130_EIP155, HANDLER_130_EIP155, GATE_130_EIP155, MULTISEND_130, SIM_ACCESSOR_130),
            SafeSpec(string.concat(prefix, "-1.3.0-l2-canon"), FACTORY_130, SAFE_130_L2_CANON, HANDLER_130_CANON, GATE_130_CANON, MULTISEND_130, SIM_ACCESSOR_130),
            SafeSpec(string.concat(prefix, "-1.3.0-l2-eip155"), FACTORY_130, SAFE_130_L2_EIP155, HANDLER_130_EIP155, GATE_130_EIP155, MULTISEND_130, SIM_ACCESSOR_130),
            SafeSpec(string.concat(prefix, "-1.4.1"), FACTORY_141, SAFE_141, HANDLER_141, GATE_141, MULTISEND_141, SIM_ACCESSOR_141),
            SafeSpec(string.concat(prefix, "-1.4.1-l2"), FACTORY_141, SAFE_141_L2, HANDLER_141, GATE_141, MULTISEND_141, SIM_ACCESSOR_141),
            SafeSpec(string.concat(prefix, "-1.5.0"), FACTORY_150, SAFE_150, HANDLER_150, address(0), MULTISEND_150, address(0)),
            SafeSpec(string.concat(prefix, "-1.5.0-l2"), FACTORY_150, SAFE_150_L2, HANDLER_150, address(0), MULTISEND_150, address(0))
        ];
    }

    function test_deployedBytecodeMatchesLocalOnAllThreeChains() public {
        _fork(_ethRpc(), "ETH_FORK_BLOCK");
        _verifyChainDeployments();

        _fork(_baseRpc(), "BASE_FORK_BLOCK");
        _verifyChainDeployments();

        _fork(_arbRpc(), "ARB_FORK_BLOCK");
        _verifyChainDeployments();
    }

    function test_allEightOfficialSafeVersionsOnEthereum() public {
        _fork(_ethRpc(), "ETH_FORK_BLOCK");
        SafeSpec[8] memory specs = _allOfficialSpecs("eth");
        for (uint256 i = 0; i < specs.length; i++) {
            _exerciseFullLifecycle(specs[i], 1000 + i);
        }
    }

    function test_officialSafeVersionsOnBase() public {
        _fork(_baseRpc(), "BASE_FORK_BLOCK");
        SafeSpec[8] memory specs = _allOfficialSpecs("base");
        for (uint256 i = 0; i < specs.length; i++) {
            _exerciseFullLifecycle(specs[i], 2000 + i);
        }
    }

    function test_officialSafeVersionsOnArbitrum() public {
        _fork(_arbRpc(), "ARB_FORK_BLOCK");
        SafeSpec[8] memory specs = _allOfficialSpecs("arb");
        for (uint256 i = 0; i < specs.length; i++) {
            _exerciseFullLifecycle(specs[i], 3000 + i);
        }
    }

    function _assertPreflightExitOk(address safe, address guardAddr) internal {
        address helper = address(0x00000000000000000000000000000000C0519Aef);
        uint256 snap = vm.snapshotState();
        vm.etch(helper, type(PreflightHelper).runtimeCode);
        vm.store(safe, bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(safe, keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        (bool ok, string memory reason) = PreflightHelper(helper).verifyExit(safe, guardAddr);
        assertTrue(ok, reason);
        vm.revertToState(snap);
    }

    function _assertPreflightRemoveOk(address safe, address guardAddr, bytes memory removeBatch, address expectedHandler) internal {
        address helper = address(0x00000000000000000000000000000000C0519Aef);
        uint256 snap = vm.snapshotState();
        vm.etch(helper, type(PreflightHelper).runtimeCode);
        vm.store(safe, bytes32(uint256(4)), bytes32(uint256(1)));
        vm.store(safe, keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));
        (bool ok, string memory reason) =
            PreflightHelper(helper).verifyRemove(safe, guardAddr, MULTISEND_141, removeBatch, 1, expectedHandler);
        assertTrue(ok, reason);
        vm.revertToState(snap);
    }

    function _exerciseLegacyGuardRecovery(address legacyGuard, address legacyGate, uint256 salt) internal {
        (address[] memory owners,) = _sortedOwners();
        bytes memory init = abi.encodeCall(
            IRealSafe.setup, (owners, 2, address(0), "", HANDLER_141, address(0), 0, payable(address(0)))
        );
        address safe = IRealFactory(FACTORY_141).createProxyWithNonce(SAFE_141_L2, init, salt);
        vm.deal(safe, 1 ether);

        if (legacyGate != address(0)) {
            assertTrue(_execBoth(safe, safe, 0, abi.encodeWithSignature("setFallbackHandler(address)", legacyGate), 0));
            assertEq(_slotAddr(safe, FALLBACK_SLOT), legacyGate);
        }

        // Install legacy guard with a dead cosigner.
        assertTrue(
            _execBoth(safe, legacyGuard, 0, abi.encodeCall(IRealLegacyGuard.setup, (address(0xDEAD), POLICY, 1 days)), 0)
        );
        assertTrue(_execBoth(safe, safe, 0, abi.encodeWithSignature("setGuard(address)", legacyGuard), 0));
        assertTrue(IRealLegacyGuard(legacyGuard).enforcing(safe));

        // Verify PreflightHelper.verifyExit works on this legacy guard too.
        _assertPreflightExitOk(safe, legacyGuard);

        // Exit legacy guard without co-signer.
        assertTrue(_execBoth(safe, legacyGuard, 0, abi.encodeCall(IRealLegacyGuard.scheduleDisable, ()), 0));
        vm.warp(block.timestamp + 1 days);
        assertFalse(IRealLegacyGuard(legacyGuard).enforcing(safe));

        // Legacy guards v1/v2/v3 do NOT implement disable(); remove must omit it.
        vm.prank(safe);
        (bool disableOk,) = legacyGuard.call(abi.encodeCall(CosignerGuard.disable, ()));
        assertFalse(disableOk);

        // Execute removal (setGuard(0) + restore handler if gate was installed).
        if (legacyGate != address(0)) {
            address[] memory targets = new address[](2);
            bytes[] memory datas = new bytes[](2);
            targets[0] = safe;
            datas[0] = abi.encodeWithSignature("setGuard(address)", address(0));
            targets[1] = safe;
            datas[1] = abi.encodeWithSignature("setFallbackHandler(address)", HANDLER_141);
            bytes memory removeBatch = _packMultiSend(targets, datas);
            _assertPreflightRemoveOk(safe, legacyGuard, removeBatch, HANDLER_141);
            assertTrue(_execBoth(safe, MULTISEND_141, 0, removeBatch, 1));
            assertEq(_slotAddr(safe, FALLBACK_SLOT), HANDLER_141);
        } else {
            assertTrue(_execBoth(safe, safe, 0, abi.encodeWithSignature("setGuard(address)", address(0)), 0));
        }
        assertEq(_slotAddr(safe, GUARD_SLOT), address(0));

        // Cleanly install the current CosignerGuard v4.
        SafeSpec memory spec =
            SafeSpec("base-migrated", FACTORY_141, SAFE_141_L2, HANDLER_141, GATE_141, MULTISEND_141, SIM_ACCESSOR_141);
        bytes memory installBatch = _buildInstallBatch(safe, spec, vm.addr(COSIGNER_KEY), 2 days);
        assertTrue(_execBoth(safe, MULTISEND_141, 0, installBatch, 1));
        assertEq(_slotAddr(safe, GUARD_SLOT), DEPLOYED_GUARD);
        assertTrue(CosignerGuard(DEPLOYED_GUARD).enforcing(safe));
    }

    function test_legacyGuardExitAndMigrationToNewGuardOnBase() public {
        _fork(_baseRpc(), "BASE_FORK_BLOCK");
        _exerciseLegacyGuardRecovery(LEGACY_GUARD, address(0), 4000);
        _exerciseLegacyGuardRecovery(LEGACY_GUARD_V2, GATE_141_V2, 4001);
        _exerciseLegacyGuardRecovery(LEGACY_GUARD_V3, GATE_141_V3, 4002);
    }

    function test_preflightRejectsPre130SafesOnEthereum() public {
        _fork(_ethRpc(), "ETH_FORK_BLOCK");
        (address[] memory owners,) = _sortedOwners();
        address[2] memory oldSingletons = [SAFE_111, SAFE_120];
        address helper = address(0x00000000000000000000000000000000C0519Aef);

        for (uint256 i = 0; i < oldSingletons.length; i++) {
            bytes memory init = abi.encodeCall(
                IRealSafe.setup, (owners, 2, address(0), "", address(0), address(0), 0, payable(address(0)))
            );
            address oldSafe = IRealFactory(FACTORY_130).createProxyWithNonce(oldSingletons[i], init, 5000 + i);
            SafeSpec memory spec =
                SafeSpec("old", FACTORY_130, oldSingletons[i], address(0), address(0), MULTISEND_130, address(0));
            bytes memory installBatch = _buildInstallBatch(oldSafe, spec, vm.addr(COSIGNER_KEY), 1 days);

            vm.etch(helper, type(PreflightHelper).runtimeCode);
            vm.store(oldSafe, bytes32(uint256(4)), bytes32(uint256(1)));
            vm.store(oldSafe, keccak256(abi.encode(helper, uint256(2))), bytes32(uint256(1)));

            (bool ok,) = PreflightHelper(helper).verifyEnable(
                PreflightHelper.EnableCheck({
                    safe: oldSafe,
                    guard: DEPLOYED_GUARD,
                    expectedCosigner: vm.addr(COSIGNER_KEY),
                    expectedPolicyHash: POLICY,
                    expectedExitDelay: 1 days,
                    expectedFallbackHandler: address(0),
                    installTo: MULTISEND_130,
                    installData: installBatch,
                    installOperation: 1
                })
            );
            assertFalse(ok, "pre-1.3.0 Safe must fail preflight");
        }
    }
}
