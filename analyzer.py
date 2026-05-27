import hashlib
import requests
from utils import (print_info, print_success, print_warning,
                   print_error, identify_hash, check_password_strength,
                   hash_password)

def analyze_hash(hash_string):
    print_info(f"Analyzing hash: {hash_string}")
    hash_type = identify_hash(hash_string)
    print_success(f"Identified hash type: {hash_type}")
    print_info(f"Hash length: {len(hash_string)} characters")
    return hash_type

def check_breach(password):
    print_info(f"Checking '{password}' against HaveIBeenPwned database...")
    try:
        sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            hashes = response.text.splitlines()
            for line in hashes:
                h, count = line.split(":")
                if h == suffix:
                    print_warning(f"PASSWORD FOUND IN {count} DATA BREACHES!")
                    print_warning("This password has been leaked — never use it!")
                    return int(count)
            print_success("Password NOT found in any known data breaches")
            return 0
        else:
            print_error("Could not reach HaveIBeenPwned API")
            return -1
    except Exception as e:
        print_error(f"Breach check failed: {e}")
        return -1

def analyze_password(password):
    print_info("=" * 55)
    print_info(f"Analyzing password: {'*' * len(password)}")
    print_info("=" * 55)

    strength, score, feedback, color = check_password_strength(password)
    print()
    print_info(f"Password length: {len(password)} characters")
    print(color + f"[*] Strength: {strength} ({score}/6)")

    if feedback:
        print_warning("Suggestions to improve:")
        for tip in feedback:
            print_warning(f"  → {tip}")

    print()
    print_info("Generated hashes for this password:")
    for algo in ["md5", "sha1", "sha256", "sha512"]:
        hashed = hash_password(password, algo)
        print_success(f"  {algo.upper():8} {hashed}")

    print()
    breach_count = check_breach(password)

    return {
        "password_length": len(password),
        "strength": strength,
        "score": score,
        "breach_count": breach_count,
        "feedback": feedback
    }