// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/Vault.sol";

contract PoC_ReentrancyTest is Test {
    Vault public vault;
    address public attacker = address(0xBEEF);

    function setUp() public {
        vault = new Vault();
        vm.deal(address(vault), 10 ether);
        vm.deal(attacker, 1 ether);
    }

    function test_Exploit_Reentrancy() public {
        vm.prank(attacker);
        vault.deposit{value: 1 ether}();
        vault.withdraw(1 ether);
        assertLt(address(vault).balance, 10 ether);
    }
}
