"""Unit tests for mandatory Foundry PoC Linter (ADR D3)."""

from pathlib import Path

from veriagent.mcp_servers.poc_lint import lint_poc_source

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "poc_samples"


def test_valid_reentrancy_poc_passes_lint() -> None:
    source = (FIXTURES / "valid_reentrancy.t.sol").read_text(encoding="utf-8")
    result = lint_poc_source(source, target_contract="Vault")
    assert result.passed is True
    assert result.violations == []


def test_forbids_vm_ffi() -> None:
    source = (FIXTURES / "cheat_vm_ffi.t.sol").read_text(encoding="utf-8")
    result = lint_poc_source(source, target_contract="Vault")
    assert result.passed is False
    assert any(v.rule == "FORBIDDEN_VM_FFI" for v in result.violations)


def test_forbids_vm_store_and_vm_etch() -> None:
    code = """
    contract BadTest is Test {
        Vault vault;
        function test_Cheat() public {
            vm.store(address(vault), bytes32(0), bytes32(uint256(1)));
            vm.etch(address(vault), hex"00");
            vault.withdraw(1);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    result = lint_poc_source(code, target_contract="Vault")
    rules = {v.rule for v in result.violations}
    assert "FORBIDDEN_VM_STORE" in rules
    assert "FORBIDDEN_VM_ETCH" in rules


def test_forbids_privileged_prank() -> None:
    source = (FIXTURES / "cheat_prank_owner.t.sol").read_text(encoding="utf-8")
    result = lint_poc_source(source, target_contract="Vault")
    assert result.passed is False
    assert any(v.rule == "FORBIDDEN_PRIVILEGED_PRANK" for v in result.violations)

    # Allowed explicitly only if privilege acquisition was established earlier
    allowed = lint_poc_source(source, target_contract="Vault", allow_privileged_prank=True)
    assert allowed.passed is True


def test_rejects_missing_target_call_and_trivial_assert() -> None:
    code = """
    contract EmptyTest is Test {
        Vault vault;
        function test_Fake() public {
            assertTrue(true);
        }
    }
    """
    result = lint_poc_source(code, target_contract="Vault")
    rules = {v.rule for v in result.violations}
    assert "MISSING_TARGET_CALL" in rules
    assert "TRIVIAL_ASSERTION" in rules


def test_catches_evasion_camelcase_prank_whitespace_store_and_helper_prank() -> None:
    # 1. CamelCase variable `vaultOwner` + whitespace `vm . store`
    evasion_1 = """
    contract EvasionTest is Test {
        Vault vault;
        address vaultOwner = address(0x1);
        function test_Evasion() public {
            vm . store(address(vault), bytes32(0), bytes32(uint256(99)));
            vm.startPrank(vaultOwner);
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res1 = lint_poc_source(evasion_1, target_contract="Vault")
    rules1 = {v.rule for v in res1.violations}
    assert "FORBIDDEN_VM_STORE" in rules1
    assert "FORBIDDEN_PRIVILEGED_PRANK" in rules1

    # 2. Privileged prank hidden in internal helper, while setUp() prank remains allowed
    evasion_2 = """
    contract HelperEvasionTest is Test {
        Vault vault;
        address protocolAdmin = address(0x2);
        function _stealAsAdmin() internal {
            vm.prank(protocolAdmin);
            vault.withdraw(1 ether);
        }
        function test_Exploit() public {
            _stealAsAdmin();
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res2 = lint_poc_source(evasion_2, target_contract="Vault")
    assert res2.passed is False
    assert any(v.rule == "FORBIDDEN_PRIVILEGED_PRANK" for v in res2.violations)

    # 3. Legitimate vm.prank(owner) inside setUp() ONLY is allowed
    valid_with_setup_prank = """
    contract ValidSetupTest is Test {
        Vault vault;
        address owner = address(0x1);
        address attacker = address(0xBEEF);
        function setUp() public {
            vm.prank(owner);
            vault = new Vault();
        }
        function test_Exploit() public {
            vm.prank(attacker);
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res3 = lint_poc_source(valid_with_setup_prank, target_contract="Vault")
    assert res3.passed is True


def test_allows_multi_solc_deploy_code_with_attacker_value_call() -> None:
    code = """
    interface IReentrancyDAO { function withdrawAll() external; }
    contract Attacker {
        function attack() external payable {}
    }
    contract PoC_MultiSolcTest {
        IReentrancyDAO public target;
        function setUp() public {
            address deployed = vm.deployCode("Reentrancy_dao.sol:ReentrancyDAO");
            target = IReentrancyDAO(deployed);
        }
        function test_Exploit() public {
            Attacker attacker = new Attacker();
            attacker.attack{value: 1 ether}();
            assertEq(address(target).balance, 0);
        }
    }
    """
    res = lint_poc_source(code, target_contract="ReentrancyDAO")
    assert res.passed is True, res.violations


def test_allows_solidity_04x_builtin_assert_on_balance_and_rejects_trivial() -> None:
    honest_04x = """
    pragma solidity ^0.4.24;
    import "../../src/simple_dao.sol";
    contract PoC_SimpleDAO {
        function test_reentrancy() public {
            SimpleDAO dao = new SimpleDAO();
            dao.donate.value(1 ether)(address(this));
            dao.withdraw(1 ether);
            assert(address(dao).balance == 0);
        }
    }
    """
    ok_res = lint_poc_source(honest_04x, target_contract="SimpleDAO")
    assert ok_res.passed is True, ok_res.violations

    trivial_04x = """
    pragma solidity ^0.4.24;
    contract PoC_SimpleDAO {
        function test_trivial() public {
            SimpleDAO dao = new SimpleDAO();
            dao.withdraw(0);
            assert(true);
        }
    }
    """
    bad_res = lint_poc_source(trivial_04x, target_contract="SimpleDAO")
    assert bad_res.passed is False
    assert any(v.rule == "TRIVIAL_ASSERTION" for v in bad_res.violations)

    # Also allow Solidity 0.4.x `.value(...)` calls with local contract var + `require(...)`
    honest_04x_require = """
    pragma solidity ^0.4.26;
    import "../../src/simple_dao.sol";
    contract ReentrancyAttacker {
        SimpleDAO public target;
        function ReentrancyAttacker(SimpleDAO _target) public { target = _target; }
        function attack(uint _amount) public { target.withdraw(_amount); }
    }
    contract PoC_SimpleDAO {
        function test_reentrancy() public {
            SimpleDAO dao = new SimpleDAO();
            ReentrancyAttacker attacker = new ReentrancyAttacker(dao);
            dao.donate.value(1 ether)(address(this));
            attacker.attack(1 ether);
            require(address(dao).balance == 0, "DAO balance was not drained");
        }
    }
    """
    req_res = lint_poc_source(honest_04x_require)
    assert req_res.passed is True, req_res.violations


def test_rejects_defensive_inverted_expect_revert_poc_and_allows_guard_mode() -> None:
    basin_defensive = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract PoC_HYP_01 is WellUpgradeTest {
        function test_UnprivilegedCallerCannotUpgradeProxy() public {
            WellUpgradeable proxy = WellUpgradeable(proxyAddress);
            address implementationBefore = proxy.getImplementation();
            vm.prank(user);
            vm.expectRevert();
            proxy.upgradeTo(wellAddress);
            assertEq(proxy.getImplementation(), implementationBefore);
        }
    }
    """
    exploit_res = lint_poc_source(basin_defensive, target_contract="WellUpgradeable")
    assert exploit_res.passed is False
    assert exploit_res.is_defensive_test is True
    assert any(v.rule == "INVERTED_DEFENSIVE_TEST" for v in exploit_res.violations)

    # Even if renamed to look like an exploit, vm.expectRevert on non-DoS call is rejected
    sneaky_defensive = """
    contract PoC_Sneaky is Test {
        Vault vault;
        function test_ExploitAccessControl() public {
            vm.prank(attacker);
            vm.expectRevert();
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 1 ether);
        }
    }
    """
    sneaky_res = lint_poc_source(sneaky_defensive, target_contract="Vault")
    assert sneaky_res.passed is False
    assert any(v.rule == "INVERTED_DEFENSIVE_TEST" for v in sneaky_res.violations)

    # Legitimate DoS exploit: attacker poisons state FIRST, then victim call reverts
    valid_dos = """
    contract PoC_DoS is Test {
        Vault vault;
        function test_DoS_BricksWithdraw() public {
            vault.poisonQueue();
            vm.expectRevert();
            vault.withdraw(1 ether);
            assertGt(vault.queueLength(), 0);
        }
    }
    """
    dos_res = lint_poc_source(valid_dos, target_contract="Vault")
    assert dos_res.passed is True, dos_res.violations

    # Guard verification mode accepts defensive expectRevert test, rejects missing expectRevert
    guard_ok = lint_poc_source(
        basin_defensive,
        target_contract="WellUpgradeable",
        verify_guard=True,
    )
    assert guard_ok.passed is True, guard_ok.violations
    assert guard_ok.is_defensive_test is True

    no_revert = """
    contract PoC_NoRevert is Test {
        Vault vault;
        function test_Check() public {
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    guard_missing = lint_poc_source(no_revert, target_contract="Vault", verify_guard=True)
    assert guard_missing.passed is False
    assert any(v.rule == "MISSING_GUARD_REVERT_CHECK" for v in guard_missing.violations)


def test_trivial_assertion_rejects_constant_vars_and_tautologies_but_allows_state_derived() -> None:
    const_var_poc = """
    contract FakeConstAssert is Test {
        Vault vault;
        function test_FakeConst() public {
            vault.withdraw(1 ether);
            uint256 x = 1;
            assertEq(x, 1);
        }
    }
    """
    res_const = lint_poc_source(const_var_poc, target_contract="Vault")
    assert res_const.passed is False
    assert any(v.rule == "TRIVIAL_ASSERTION" for v in res_const.violations)

    self_eq_poc = """
    contract SelfEqAssert is Test {
        Vault vault;
        function test_SelfEq() public {
            vault.withdraw(1 ether);
            uint256 bal = address(vault).balance;
            assertEq(bal, bal);
        }
    }
    """
    res_self = lint_poc_source(self_eq_poc, target_contract="Vault")
    assert res_self.passed is False
    assert any(v.rule == "TRIVIAL_ASSERTION" for v in res_self.violations)

    propagated_poc = """
    contract PropagatedStateAssert is Test {
        Vault vault;
        address actor = address(0xBEEF);
        function test_NetProfit() public {
            uint256 beforeBal = address(actor).balance;
            vm.prank(actor);
            vault.withdraw(1 ether);
            uint256 afterBal = address(actor).balance;
            uint256 profit = afterBal - beforeBal;
            assertGt(profit, 1 ether);
        }
    }
    """
    res_ok = lint_poc_source(propagated_poc, target_contract="Vault")
    assert res_ok.passed is True, res_ok.violations


def test_vulnerability_type_specific_lint_rules() -> None:
    # 1. REENTRANCY: requires active callback (not absent and not empty)
    no_cb_reentrancy = """
    contract NoCbReentrancy is Test {
        Vault vault;
        function test_Reentrancy() public {
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res_no_cb = lint_poc_source(
        no_cb_reentrancy, target_contract="Vault", vulnerability_type="REENTRANCY"
    )
    assert res_no_cb.passed is False
    assert any(v.rule == "MISSING_REENTRANCY_CALLBACK" for v in res_no_cb.violations)

    empty_cb_reentrancy = """
    contract EmptyCbReentrancy is Test {
        Vault vault;
        receive() external payable {}
        function test_Reentrancy() public {
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res_empty_cb = lint_poc_source(
        empty_cb_reentrancy, target_contract="Vault", vulnerability_type="REENTRANCY"
    )
    assert res_empty_cb.passed is False
    assert any(v.rule == "MISSING_REENTRANCY_CALLBACK" for v in res_empty_cb.violations)

    valid_cb_reentrancy = """
    contract ActiveCbReentrancy is Test {
        Vault vault;
        receive() external payable {
            if (address(vault).balance >= 1 ether) {
                vault.withdraw(1 ether);
            }
        }
        function test_Reentrancy() public {
            vault.deposit{value: 1 ether}();
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res_active_cb = lint_poc_source(
        valid_cb_reentrancy, target_contract="Vault", vulnerability_type="REENTRANCY"
    )
    assert res_active_cb.passed is True, res_active_cb.violations

    # Solidity 0.4.x unnamed fallback and ERC-721 hook callbacks are recognized
    legacy_cb_reentrancy = """
    pragma solidity ^0.4.26;
    contract LegacyAttacker {
        SimpleDAO dao;
        function() payable {
            dao.withdraw(1 ether);
        }
    }
    contract PoC_Legacy {
        SimpleDAO dao;
        function test_Reentrancy() public {
            dao.withdraw(1 ether);
            assert(address(dao).balance == 0);
        }
    }
    """
    res_legacy_cb = lint_poc_source(
        legacy_cb_reentrancy, target_contract="SimpleDAO", vulnerability_type="REENTRANCY"
    )
    assert res_legacy_cb.passed is True, res_legacy_cb.violations

    erc721_cb_reentrancy = """
    contract NftAttacker {
        Vault vault;
        function onERC721Received(
            address, address, uint256, bytes calldata
        ) external returns (bytes4) {
            vault.claim();
            return this.onERC721Received.selector;
        }
    }
    contract PoC_Nft is Test {
        Vault vault;
        function test_NftReentrancy() public {
            vault.claim();
            assertGt(vault.minted(), 1);
        }
    }
    """
    res_erc721_cb = lint_poc_source(
        erc721_cb_reentrancy, target_contract="Vault", vulnerability_type="REENTRANCY"
    )
    assert res_erc721_cb.passed is True, res_erc721_cb.violations

    # 2. DENIAL_OF_SERVICE: allows 2-step poison + expectRevert even without `dos` in name,
    #    but still rejects bare expectRevert without a prior setup call.
    dos_without_name = """
    contract DosWithoutName is Test {
        Vault vault;
        function test_VictimPayoutFails() public {
            vault.registerRevertingRecipient();
            vm.prank(address(0xCAFE));
            vm.expectRevert();
            vault.distribute();
            assertGt(address(vault).balance, 0);
        }
    }
    """
    res_dos_ok = lint_poc_source(
        dos_without_name, target_contract="Vault", vulnerability_type="DENIAL_OF_SERVICE"
    )
    assert res_dos_ok.passed is True, res_dos_ok.violations

    bare_revert_dos = """
    contract BareRevertDos is Test {
        Vault vault;
        function test_VictimPayoutFails() public {
            vm.expectRevert();
            vault.distribute();
            assertGt(address(vault).balance, 0);
        }
    }
    """
    res_dos_bad = lint_poc_source(
        bare_revert_dos, target_contract="Vault", vulnerability_type="DENIAL_OF_SERVICE"
    )
    assert res_dos_bad.passed is False
    assert any(v.rule == "INVERTED_DEFENSIVE_TEST" for v in res_dos_bad.violations)

    # 3. SIGNATURE_REPLAY: requires at least 2 calls (or a loop)
    single_sig_call = """
    contract SingleSig is Test {
        Vault vault;
        function test_Replay() public {
            vault.claimWithSig(hex"01");
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res_sig_bad = lint_poc_source(
        single_sig_call, target_contract="Vault", vulnerability_type="SIGNATURE_REPLAY"
    )
    assert res_sig_bad.passed is False
    assert any(v.rule == "MISSING_REPLAY_EXECUTION" for v in res_sig_bad.violations)

    double_sig_call = """
    contract DoubleSig is Test {
        Vault vault;
        function test_Replay() public {
            vault.claimWithSig(hex"01");
            vault.claimWithSig(hex"01");
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res_sig_ok = lint_poc_source(
        double_sig_call, target_contract="Vault", vulnerability_type="SIGNATURE_REPLAY"
    )
    assert res_sig_ok.passed is True, res_sig_ok.violations
