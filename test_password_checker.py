"""Direct assertion tests for the password-checker functions."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import password_checker

from password_checker import (
    check_length,
    check_digit,
    check_username,
    check_rotation,
    check_breach,
    breach_verdicts,
    length_verdicts,
    rotation_verdicts,
    run_check,
    log_check,
    read_audit_log,
    is_valid_account_name,
    measure_validator,
    find_planted_lines,
    load_credentials,
    load_breached,
    write_report,
    save_summary,
    load_summary,
    load_history,
    add_to_history,
    save_history,
    policy,
)


TEST_DIR = Path(__file__).resolve().parent
known_breached = load_breached(TEST_DIR / "breached.txt")
password_checker.AUDIT_LOG = "test_audit_log.jsonl"


def print_test_summary(all_tests_passed):
    """Prints the test summary. Takes all_tests_passed: bool. Returns None."""
    if all_tests_passed:
        print('-' * 50)
        print('All 39 tests passed')
    else:
        print('-' * 50)
        print('FAIL: One or more tests failed.')


def run_tests():
    """Run the password-checker assertions."""
    try:
        # Each assertion checks one expected result before its PASS message is printed.
        # policy: expected value and required setting
        assert policy["strong_length"] == 15
        print('PASS: policy includes the expected strong-length requirement')

        assert "require_digit" in policy
        print('PASS: policy includes the require_digit setting')

        # check_length: weak password and strong password
        length_ok, length_verdict = check_length('pass', policy)
        assert length_ok == False
        print('PASS: check_length correctly identified weak password')

        length_ok, length_verdict = check_length('a' * 16, policy)
        assert length_ok == True
        print('PASS: check_length correctly identified strong password')

        # check_digit: no digit and at least one digit
        has_digit = check_digit('Password')
        assert has_digit == False
        print('PASS: check_digit correctly identified a password with no digits')

        has_digit = check_digit('Password1')
        assert has_digit == True
        print('PASS: check_digit correctly identified a password with a digit')

        # check_username: matching and non-matching values
        not_username = check_username('student', 'student')
        assert not_username == False
        print('PASS: check_username correctly identified matching username and password')

        not_username = check_username('SafePassword1', 'student')
        assert not_username == True
        print('PASS: check_username correctly identified different username and password')

        # check_rotation: unacceptable and acceptable intervals
        rotation_ok, rotation_verdict = check_rotation(18, policy)
        assert rotation_ok == False
        print('PASS: check_rotation correctly identified an unacceptable interval')

        rotation_ok, rotation_verdict = check_rotation(6, policy)
        assert rotation_ok == True
        print('PASS: check_rotation correctly identified an acceptable interval')

        # load_credentials: list result and expected dictionary keys
        credentials = load_credentials(TEST_DIR / 'credentials.txt')
        assert isinstance(credentials, list)
        print('PASS: load_credentials returned a list')

        assert 'account' in credentials[0]
        print('PASS: load_credentials returned credential dictionaries with account keys')

        # load_breached: list result and known password
        breached_passwords = load_breached(TEST_DIR / 'breached.txt')
        assert isinstance(breached_passwords, list)
        print('PASS: load_breached returned a list')

        assert 'password123' in breached_passwords
        print('PASS: load_breached included password123')

        # breach_verdicts: known breached account, unknown username, and no passwords exposed
        result = breach_verdicts("jsmith", credentials, known_breached)
        assert result["accounts"][0] == {"account": "Gmail", "on_breach_list": True}
        print('PASS: breach_verdicts marked the Gmail password as on the breach list')

        result = breach_verdicts("nobody", credentials, known_breached)
        assert result["accounts"] == []
        print('PASS: breach_verdicts returned no accounts for nobody')

        result = breach_verdicts("jsmith", credentials, known_breached)
        result_text = json.dumps(result)
        credential_passwords = [
            credential["password"]
            for credential in credentials
            if credential["account"] != "SSH Server"
        ]
        assert all(password not in result_text for password in credential_passwords)
        print('PASS: breach_verdicts result contains no credential passwords')

        # New verdict helpers and dispatcher: expected results and unknown check rejection
        result = length_verdicts("jsmith", credentials, known_breached)
        assert result["accounts"][2] == {"account": "VPN", "long_enough": True}
        print('PASS: length_verdicts marked the third jsmith account as long enough')

        result = rotation_verdicts("jsmith", credentials, known_breached)
        assert result["accounts"][1] == {
            "account": "SSH Server",
            "rotation_months": 24,
            "rotation_ok": False,
        }
        print('PASS: rotation_verdicts reported the SSH Server rotation failure')

        assert run_check("check_breach", "jsmith", credentials, known_breached) == (
            breach_verdicts("jsmith", credentials, known_breached)
        )
        print('PASS: run_check dispatched check_breach to breach_verdicts')

        assert run_check(
            "reset_password", "jsmith", credentials, known_breached
        ) == {"error": "unknown check"}
        print('PASS: run_check refused a name that is not one of its checks')

        # write_report: verify that every supplied line is written to the file
        test_lines = ['first test line', 'second test line']
        write_report(test_lines, TEST_DIR / 'test_report.txt')
        with open(TEST_DIR / 'test_report.txt', 'r') as f:
            report_text = f.read()
        assert report_text == 'first test line\nsecond test line\n'
        print('PASS: write_report wrote the expected report text')

        # save_summary/load_summary: preserve data and avoid writing passwords to JSON
        sample = {
            'total': 2,
            'passed': 1,
            'failed': 1,
            'critical': 1,
            'failed_accounts': ['Gmail'],
            'critical_accounts': ['Gmail'],
        }
        save_summary(sample, TEST_DIR / 'test_summary.json')
        loaded_summary = load_summary(TEST_DIR / 'test_summary.json')

        assert loaded_summary == sample
        print('PASS: save_summary and load_summary gave back the same dictionary')

        assert isinstance(loaded_summary['failed_accounts'], list)
        print('PASS: loaded failed_accounts is a list')

        with open(TEST_DIR / 'test_summary.json', 'r', encoding='utf-8') as f:
            saved_summary_text = f.read()
        assert all(credential['password'] not in saved_summary_text for credential in credentials)
        print('PASS: saved summary does not contain credential passwords')

        # history: first-run loading, numbering, trimming, and JSON round trip
        assert load_history(TEST_DIR / 'test_missing_history.json') == []
        print('PASS: load_history returned an empty list for a missing file')

        history = add_to_history([], sample, 2)
        assert len(history) == 1 and history[0]['run'] == 1
        print('PASS: add_to_history started an empty history at run 1')

        history = []
        for i in range(3):
            history = add_to_history(history, sample, 2)
        assert [entry['run'] for entry in history] == [2, 3]
        print('PASS: add_to_history kept only the newest 2 runs')

        history_file = TEST_DIR / 'test_audit_history.json'
        save_history(history, history_file)
        assert load_history(history_file) == history
        print('PASS: save_history and load_history gave back the same history')

        # Start the audit-log tests with a fresh test log.
        if os.path.exists("test_audit_log.jsonl"):
            os.remove("test_audit_log.jsonl")

        result = length_verdicts("jsmith", credentials, known_breached)
        log_check("check_length", "jsmith", result, "test_audit_log.jsonl")
        entries = read_audit_log("test_audit_log.jsonl")
        assert set(entries[0]) == {"check", "result", "time", "username"}
        print('PASS: log_check wrote exactly the required entry keys')

        run_check("check_length", "jsmith", credentials, known_breached)
        run_check("reset_password", "jsmith", credentials, known_breached)
        entries = read_audit_log("test_audit_log.jsonl")
        assert [entry["check"] for entry in entries] == [
            "check_length", "check_length", "reset_password"
        ]
        print('PASS: run_check logged the accepted and refused checks in order')

        with open("test_audit_log.jsonl", "r", encoding="utf-8") as f:
            log_text = f.read()
        assert all(
            credential["password"] not in log_text
            for credential in credentials
            if credential["account"] != "SSH Server"
        )
        print('PASS: audit log contains no credential passwords except the SSH username')

        assert len(credentials) == 5 and all(
            is_valid_account_name(credential["account"]) for credential in credentials
        )
        print('PASS: is_valid_account_name accepted all five account names')

        assert not any(
            is_valid_account_name(name)
            for name in ("GitHub [invalid account name]", "a" * 31)
        )
        print('PASS: is_valid_account_name refused a planted name and a 31-letter name')

        assert find_planted_lines(TEST_DIR / "credentials.txt") == []
        print('PASS: find_planted_lines found no planted lines in credentials.txt')

        found = find_planted_lines(TEST_DIR / "attack_credentials.txt")
        assert len(found) == 1 and found[0]["line"] == 6
        print('PASS: find_planted_lines found the planted line in attack_credentials.txt')

        with TemporaryDirectory() as directory:
            attacks_file = Path(directory) / 'test_attacks.txt'
            attacks_file.write_text(
                'GitHub [invalid]\n\nGitHub-Work\nGitHub!\n', encoding='utf-8'
            )
            report = measure_validator(attacks_file)

        assert report['tested'] == 3 and report['blocked'] == 2
        print('PASS: measure_validator skipped the blank line and blocked 2 of 3 names')

        assert report['percent_blocked'] == 67
        print('PASS: measure_validator rounded 2 of 3 to 67 percent')

        assert report['got_through'] == ['GitHub-Work']
        print('PASS: measure_validator returned exactly the accepted name')
    except AssertionError:
        # Show a summary before raising the error so a failed test is obvious.
        print_test_summary(False)
        raise
    else:
        print_test_summary(True)


# Run the tests only when this file is executed directly, not when it is imported.
if __name__ == '__main__':
    run_tests()
