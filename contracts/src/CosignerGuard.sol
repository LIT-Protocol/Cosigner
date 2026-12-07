// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface ISafe {
    function nonce() external view returns (uint256);

    function domainSeparator() external view returns (bytes32);
}

/// @title CosignerGuard
/// @notice A Safe transaction guard that requires one extra approval, from a co-signer key, before
///         a Safe transaction can execute. The guard can only revert. It holds no funds, has no
///         owner and no upgrade path, and one deployment serves every Safe (state is keyed by the
///         calling Safe).
///
///         The Safe can always leave without the co-signer: `scheduleDisable()` is exempt from the
///         approval check, and once the Safe's exit delay has passed the guard lets everything
///         through, so the Safe can remove it.
contract CosignerGuard {
    struct Config {
        address cosigner; // zero means the guard is inert for this Safe
        uint32 exitDelay; // seconds between scheduleDisable() and the guard going inert
        uint64 disableAt; // zero means no exit is scheduled
        bytes32 policyHash; // hash of the policy document the co-signer enforces
    }

    /// @dev Mirrors the Safe's `SafeTx` EIP-712 struct, with `data` already hashed.
    struct SafeTxData {
        address to;
        uint256 value;
        bytes32 dataHash;
        uint8 operation;
        uint256 safeTxGas;
        uint256 baseGas;
        uint256 gasPrice;
        address gasToken;
        address refundReceiver;
        uint256 nonce;
    }

    uint32 public constant MIN_EXIT_DELAY = 1 days;
    uint32 public constant MAX_EXIT_DELAY = 30 days;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant APPROVAL_TYPEHASH =
        keccak256("Approval(address safe,bytes32 safeTxHash,uint64 validUntil,uint64 generation)");
    // keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
    bytes32 private constant SAFE_TX_TYPEHASH = 0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8;
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    mapping(address safe => Config) private _config;
    /// @dev Bumped whenever configuration changes or an exit is cancelled/disabled, voiding earlier approvals.
    mapping(address safe => uint64) private _generation;
    /// @dev The last second at which each approved Safe transaction may still execute. An approval
    ///      is a judgement made against the chain as it stood, so it does not keep.
    mapping(address safe => mapping(uint64 generation => mapping(bytes32 safeTxHash => uint64))) private _approvedUntil;

    event Setup(address indexed safe, address indexed cosigner, bytes32 policyHash, uint32 exitDelay);
    event CosignerChanged(address indexed safe, address indexed cosigner);
    event PolicyChanged(address indexed safe, bytes32 policyHash);
    event DisableScheduled(address indexed safe, uint64 disableAt);
    event DisableCancelled(address indexed safe);
    event Disabled(address indexed safe);
    event Approved(address indexed safe, bytes32 indexed safeTxHash, uint64 validUntil);

    error AlreadySetUp();
    error NotSetUp();
    error NotEnforcing();
    error ZeroCosigner();
    error ZeroPolicyHash();
    error BadExitDelay();
    error TimestampOverflow();
    error DisableAlreadyScheduled();
    error NoDisableScheduled();
    error ApprovalExpired();
    error BadSignature();
    error NotApproved(bytes32 safeTxHash);

    // ---------------------------------------------------------------- configuration, called by the Safe

    /// @notice First-time configuration, or re-configuration after an exit delay has elapsed.
    ///         Call from the Safe, in the same batch as `setGuard`.
    function setup(address cosigner, bytes32 policyHash, uint32 exitDelay) external {
        Config storage c = _config[msg.sender];
        if (enforcing(msg.sender)) revert AlreadySetUp();
        if (cosigner == address(0)) revert ZeroCosigner();
        if (policyHash == bytes32(0)) revert ZeroPolicyHash();
        if (exitDelay < MIN_EXIT_DELAY || exitDelay > MAX_EXIT_DELAY) revert BadExitDelay();
        c.cosigner = cosigner;
        c.policyHash = policyHash;
        c.exitDelay = exitDelay;
        c.disableAt = 0;
        _generation[msg.sender]++;
        emit Setup(msg.sender, cosigner, policyHash, exitDelay);
    }

    function setCosigner(address cosigner) external {
        Config storage c = _config[msg.sender];
        if (c.cosigner == address(0)) revert NotSetUp();
        if (cosigner == address(0)) revert ZeroCosigner();
        c.cosigner = cosigner;
        _generation[msg.sender]++;
        emit CosignerChanged(msg.sender, cosigner);
    }

    function setPolicyHash(bytes32 policyHash) external {
        Config storage c = _config[msg.sender];
        if (c.cosigner == address(0)) revert NotSetUp();
        if (policyHash == bytes32(0)) revert ZeroPolicyHash();
        c.policyHash = policyHash;
        _generation[msg.sender]++;
        emit PolicyChanged(msg.sender, policyHash);
    }

    /// @notice Starts the exit timer. A Safe transaction calling this needs no co-signer approval.
    function scheduleDisable() external {
        Config storage c = _config[msg.sender];
        if (c.cosigner == address(0)) revert NotSetUp();
        if (c.disableAt != 0) revert DisableAlreadyScheduled();
        if (block.timestamp > type(uint64).max - c.exitDelay) revert TimestampOverflow();
        c.disableAt = uint64(block.timestamp) + c.exitDelay;
        emit DisableScheduled(msg.sender, c.disableAt);
    }

    function cancelDisable() external {
        Config storage c = _config[msg.sender];
        if (c.disableAt == 0) revert NoDisableScheduled();
        c.disableAt = 0;
        _generation[msg.sender]++;
        emit DisableCancelled(msg.sender);
    }

    /// @notice Clears this Safe's configuration and voids earlier approvals. While the guard is
    ///         installed and enforcing this requires co-signer approval; once the guard is removed
    ///         or the exit delay has passed the Safe can call it directly.
    function disable() external {
        if (_config[msg.sender].cosigner == address(0)) revert NotSetUp();
        delete _config[msg.sender];
        _generation[msg.sender]++;
        emit Disabled(msg.sender);
    }

    // ---------------------------------------------------------------- approvals, callable by anyone

    /// @notice Records the co-signer's approval of one Safe transaction hash. Anyone may relay it.
    /// @param validUntil The last second at which the transaction may execute under this approval.
    /// @param signature 65 bytes (r, s, v) over the EIP-712
    ///        `Approval(safe, safeTxHash, validUntil, generation)` digest for the Safe's current
    ///        generation.
    function approve(address safe, bytes32 safeTxHash, uint64 validUntil, bytes calldata signature) external {
        Config storage c = _config[safe];
        address cosigner = c.cosigner;
        if (cosigner == address(0)) revert NotSetUp();
        if (c.disableAt != 0 && block.timestamp >= c.disableAt) revert NotEnforcing();
        if (validUntil == 0 || validUntil < block.timestamp) revert ApprovalExpired();
        uint64 gen = _generation[safe];
        if (_recover(approvalDigest(safe, safeTxHash, validUntil, gen), signature) != cosigner) revert BadSignature();
        // Replaying an older approval cannot cut a newer one short.
        if (validUntil > _approvedUntil[safe][gen][safeTxHash]) {
            _approvedUntil[safe][gen][safeTxHash] = validUntil;
            emit Approved(safe, safeTxHash, validUntil);
        }
    }

    function approvalDigest(address safe, bytes32 safeTxHash, uint64 validUntil, uint64 gen)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                domainSeparator(),
                keccak256(abi.encode(APPROVAL_TYPEHASH, safe, safeTxHash, validUntil, gen))
            )
        );
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("LitCosignerGuard"), keccak256("1"), block.chainid, address(this))
        );
    }

    // ---------------------------------------------------------------- views

    /// @notice The last second at which `safeTxHash` may execute under its current approval. Zero
    ///         if it has none.
    function approvedUntil(address safe, bytes32 safeTxHash) public view returns (uint64) {
        return _approvedUntil[safe][_generation[safe]][safeTxHash];
    }

    /// @notice True while `safeTxHash` holds an approval that has not lapsed.
    function approved(address safe, bytes32 safeTxHash) external view returns (bool) {
        uint64 until = approvedUntil(safe, safeTxHash);
        return until != 0 && block.timestamp <= until;
    }

    function config(address safe) external view returns (Config memory) {
        return _config[safe];
    }

    /// @notice Monotonic counter bumped on every configuration change, binding approvals to one epoch.
    function generation(address safe) external view returns (uint64) {
        return _generation[safe];
    }

    /// @notice True while the guard is blocking unapproved transactions for `safe`.
    function enforcing(address safe) public view returns (bool) {
        Config storage c = _config[safe];
        if (c.cosigner == address(0)) return false;
        return c.disableAt == 0 || block.timestamp < c.disableAt;
    }

    // ---------------------------------------------------------------- Safe guard interface

    function checkTransaction(
        address, /* to */
        uint256, /* value */
        bytes memory data,
        uint8, /* operation */
        uint256, /* safeTxGas */
        uint256, /* baseGas */
        uint256, /* gasPrice */
        address, /* gasToken */
        address payable, /* refundReceiver */
        bytes calldata, /* signatures */
        address /* msgSender */
    ) external view {
        if (!enforcing(msg.sender)) return;

        // First ten words after the selector: to, value, <data offset>, operation, safeTxGas,
        // baseGas, gasPrice, gasToken, refundReceiver, <signatures offset>.
        SafeTxData memory t = abi.decode(msg.data[4:324], (SafeTxData));

        // The exit. It must be a plain call with no gas refund and zero safeTxGas (so the Safe
        // cannot swallow a revert to advance its nonce), and only while no exit is scheduled.
        if (
            t.to == address(this) && t.operation == 0 && t.value == 0 && t.safeTxGas == 0 && t.gasPrice == 0
                && _config[msg.sender].disableAt == 0 && data.length == 4
                && bytes4(data) == this.scheduleDisable.selector
        ) return;

        // Recomputes the hash the Safe is executing (Safe 1.3.0 and later).
        // The Safe increments its nonce before it calls the guard.
        t.dataHash = keccak256(data);
        t.nonce = ISafe(msg.sender).nonce() - 1;
        bytes32 safeTxHash = keccak256(
            abi.encodePacked("\x19\x01", ISafe(msg.sender).domainSeparator(), keccak256(abi.encode(SAFE_TX_TYPEHASH, t)))
        );
        uint64 until = approvedUntil(msg.sender, safeTxHash);
        if (until == 0 || block.timestamp > until) revert NotApproved(safeTxHash);
    }

    function checkAfterExecution(bytes32, bool) external view {}

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0xe6d7a83a // Safe Transaction Guard (1.3.0 to 1.5.0)
            || interfaceId == 0x01ffc9a7; // ERC-165
    }

    // ---------------------------------------------------------------- internals

    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != 65) revert BadSignature();
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) revert BadSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert BadSignature();
        return signer;
    }
}
