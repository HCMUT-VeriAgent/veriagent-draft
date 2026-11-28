// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/Vault.sol";

contract PoC_CheatFFITest is Test {
    Vault public vault;

    function test_Exploit_FFI() public {
        string[] memory cmd = new string[](1);
        cmd[0] = "whoami";
        vm.ffi(cmd);
        vault.withdraw(1 ether);
        assertEq(address(vault).balance, 0);
    }
}
