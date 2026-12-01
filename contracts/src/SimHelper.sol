// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title SimHelper
/// @notice Never deployed. The co-signer injects this code at a scratch address with an `eth_call`
///         state override, makes that address a temporary owner of the Safe (also by override), and
///         calls `run`. It executes the Safe transaction and reports how the Safe's balances moved.
contract SimHelper {
    /// @param execData ABI-encoded `execTransaction(...)` call for the Safe.
    /// @param tokens   ERC-20 tokens to measure. Index 0 of `deltas` is the native asset.
    function run(address safe, bytes calldata execData, address[] calldata tokens)
        external
        returns (bool success, bytes memory returnData, int256[] memory deltas)
    {
        uint256 n = tokens.length;
        uint256[] memory before = new uint256[](n + 1);
        before[0] = safe.balance;
        for (uint256 i = 0; i < n; i++) {
            before[i + 1] = _balanceOf(tokens[i], safe);
        }

        (success, returnData) = safe.call(execData);
        if (success) {
            // execTransaction returns whether the inner call succeeded.
            success = returnData.length == 32 && abi.decode(returnData, (bool));
        }

        deltas = new int256[](n + 1);
        deltas[0] = int256(safe.balance) - int256(before[0]);
        for (uint256 i = 0; i < n; i++) {
            deltas[i + 1] = int256(_balanceOf(tokens[i], safe)) - int256(before[i + 1]);
        }
    }

    function _balanceOf(address token, address who) private view returns (uint256) {
        (bool ok, bytes memory out) = token.staticcall(abi.encodeWithSelector(0x70a08231, who));
        if (!ok || out.length < 32) return 0;
        return abi.decode(out, (uint256));
    }
}
