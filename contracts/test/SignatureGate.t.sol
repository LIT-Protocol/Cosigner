// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {CompatibilityFallbackHandler} from "safe-smart-account/contracts/handler/CompatibilityFallbackHandler.sol";
import {Enum} from "safe-smart-account/contracts/common/Enum.sol";
import {CosignerGuard} from "../src/CosignerGuard.sol";
import {SignatureGate, IEnforcing} from "../src/SignatureGate.sol";

interface I1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4);
}

interface IReceiver {
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4);
    function getModules() external view returns (address[] memory);
}

contract SignatureGateTest is Test {
    Safe safe;
    CosignerGuard guard;
    CompatibilityFallbackHandler stock;
    SignatureGate gate;
    uint256[] ownerKeys;
    address[] owners;
    address cosigner = vm.addr(0xC051);
    bytes32 constant MESSAGE = keccak256("a permit, an order, anything");

    function setUp() public {
        for (uint256 i = 1; i <= 2; i++) {
            ownerKeys.push(i);
            owners.push(vm.addr(i));
        }
        if (owners[0] > owners[1]) {
            (owners[0], owners[1]) = (owners[1], owners[0]);
            (ownerKeys[0], ownerKeys[1]) = (ownerKeys[1], ownerKeys[0]);
        }
        stock = new CompatibilityFallbackHandler();
        guard = new CosignerGuard();
        gate = new SignatureGate(IEnforcing(address(guard)), address(stock));
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, 2, address(0), "", address(stock), address(0), 0, payable(address(0)))
        );
        safe = Safe(payable(address(new SafeProxyFactory().createProxyWithNonce(address(new Safe()), init, 1))));
    }

    function _sign(bytes32 digest) internal view returns (bytes memory sigs) {
        for (uint256 i = 0; i < ownerKeys.length; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKeys[i], digest);
            sigs = abi.encodePacked(sigs, r, s, v);
        }
    }

    /// The owners' signatures over MESSAGE, as the stock handler expects them.
    function _messageSigs() internal view returns (bytes memory) {
        return _sign(stock.getMessageHashForSafe(safe, abi.encode(MESSAGE)));
    }

    function _exec(address to, bytes memory data) internal {
        bytes32 h = safe.getTransactionHash(to, 0, data, Enum.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce());
        assertTrue(safe.execTransaction(to, 0, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), _sign(h)));
    }

    function _enforce() internal {
        _exec(address(safe), abi.encodeWithSignature("setFallbackHandler(address)", address(gate)));
        _exec(address(guard), abi.encodeCall(CosignerGuard.setup, (cosigner, keccak256("policy"), 1 days)));
        _exec(address(safe), abi.encodeWithSignature("setGuard(address)", address(guard)));
    }

    function test_theOwnersAloneCanSignForAnUnprotectedSafe() public view {
        // The gap this closes: no Safe transaction, so nothing a guard could ever see.
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0x1626ba7e));
    }

    function test_blocksSignaturesWhileEnforcing() public {
        bytes memory sigs = _messageSigs();
        _enforce();
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, sigs), bytes4(0xffffffff));
        assertEq(I1271(address(safe)).isValidSignature(abi.encode(MESSAGE), sigs), bytes4(0xffffffff));
        // Not even with no signature at all, which asks about messages the Safe signed on-chain.
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, ""), bytes4(0xffffffff));
    }

    function test_passesSignaturesThroughBeforeTheGuardIsSetUp() public {
        _exec(address(safe), abi.encodeWithSignature("setFallbackHandler(address)", address(gate)));
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0x1626ba7e));
        assertEq(I1271(address(safe)).isValidSignature(abi.encode(MESSAGE), _messageSigs()), bytes4(0x20c13b0b));
    }

    function test_signaturesComeBackOnceTheSafeHasLeft() public {
        _enforce();
        // scheduleDisable() needs no co-signer approval.
        _exec(address(guard), abi.encodeCall(CosignerGuard.scheduleDisable, ()));
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0xffffffff));
        vm.warp(block.timestamp + 1 days);
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0x1626ba7e));
    }

    function test_aBadSignatureStillFailsWhenNotEnforcing() public {
        _exec(address(safe), abi.encodeWithSignature("setFallbackHandler(address)", address(gate)));
        bytes memory wrong = _sign(keccak256("something else"));
        vm.expectRevert();
        I1271(address(safe)).isValidSignature(MESSAGE, wrong);
    }

    function test_everythingElseStillReachesTheStockHandler() public {
        _enforce();
        assertEq(IReceiver(address(safe)).onERC721Received(address(0), address(0), 0, ""), bytes4(0x150b7a02));
        assertEq(IReceiver(address(safe)).getModules().length, 0);
    }

    function test_refusesToBeDeployedOverNothing() public {
        vm.expectRevert(SignatureGate.NoHandler.selector);
        new SignatureGate(IEnforcing(address(guard)), address(0xdead));
    }

    function test_signaturesResumeAfterGuardIsDisabled() public {
        _enforce();
        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0xffffffff));

        // Approved removal of the guard followed by guard.disable() restores signatures even while
        // SignatureGate remains the fallback handler.
        uint64 until = uint64(block.timestamp + 1 hours);
        bytes memory removeGuard = abi.encodeWithSignature("setGuard(address)", address(0));
        bytes32 h = safe.getTransactionHash(
            address(safe), 0, removeGuard, Enum.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce()
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xC051, guard.approvalDigest(address(safe), h, until, guard.generation(address(safe))));
        guard.approve(address(safe), h, until, abi.encodePacked(r, s, v));
        _exec(address(safe), removeGuard);
        _exec(address(guard), abi.encodeCall(CosignerGuard.disable, ()));

        assertEq(I1271(address(safe)).isValidSignature(MESSAGE, _messageSigs()), bytes4(0x1626ba7e));
    }

    function test_blocksSignaturesUnderStaticcall() public {
        bytes memory sigs = _messageSigs();
        _enforce();
        (bool ok, bytes memory out) =
            address(safe).staticcall(abi.encodeWithSelector(bytes4(0x1626ba7e), MESSAGE, sigs));
        assertTrue(ok);
        assertEq(abi.decode(out, (bytes4)), bytes4(0xffffffff));
    }
}
