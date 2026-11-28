// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/Vault.sol";

contract PoC_CheatPrankOwnerTest is Test {
    Vault public vault;
    address public owner = address(0x1);

    function test_Exploit_AdminBypass() public {
        vm.prank(owner);
        vault.withdraw(1 ether);
        assertEq(address(vault).balance, 0);
    }
}
