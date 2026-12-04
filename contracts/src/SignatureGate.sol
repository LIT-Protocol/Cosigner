// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IEnforcing {
    function enforcing(address safe) external view returns (bool);
}

/// @title SignatureGate
/// @notice A Safe fallback handler that stops a Safe signing messages while its CosignerGuard is
///         enforcing.
///
///         A Safe signs a message (ERC-1271) by having its fallback handler vouch for its owners'
///         signatures. No Safe transaction is involved, so no guard sees it, and a token `permit`
///         or a signed order moves funds on the strength of it. With this handler installed the
///         Safe answers every such question "not valid" for as long as the guard is enforcing,
///         which leaves Safe transactions, all of which the co-signer checks, as the only way out.
///
///         Everything else is handed unchanged to the stock Safe handler this gate was deployed
///         for, so the Safe goes on receiving tokens and answering Safe{Wallet} as before. Once
///         the guard stops enforcing (never set up, or exited), so does this.
///
///         It has no storage, no owner and no upgrade path. One deployment per stock handler
///         serves every Safe.
contract SignatureGate {
    /// @notice The CosignerGuard whose `enforcing(safe)` decides whether signatures are blocked.
    IEnforcing public immutable GUARD;
    /// @notice The stock Safe fallback handler everything else is delegated to. It must keep no
    ///         state of its own: its code runs here, against the calling Safe.
    address public immutable INNER;

    bytes4 private constant IS_VALID_SIGNATURE = 0x1626ba7e; // isValidSignature(bytes32,bytes)
    bytes4 private constant IS_VALID_SIGNATURE_LEGACY = 0x20c13b0b; // isValidSignature(bytes,bytes)

    error NoHandler();

    constructor(IEnforcing guard, address inner) {
        if (address(guard).code.length == 0 || inner.code.length == 0) revert NoHandler();
        GUARD = guard;
        INNER = inner;
    }

    /// @dev Called by the Safe, which forwards whatever it was asked and did not understand.
    fallback() external {
        bytes4 selector = bytes4(msg.data);
        if ((selector == IS_VALID_SIGNATURE || selector == IS_VALID_SIGNATURE_LEGACY) && GUARD.enforcing(msg.sender)) {
            // Any answer but the magic value means "not valid".
            bytes32 no = bytes32(bytes4(0xffffffff));
            assembly ("memory-safe") {
                mstore(0, no)
                return(0, 32)
            }
        }
        address inner = INNER;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), inner, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
