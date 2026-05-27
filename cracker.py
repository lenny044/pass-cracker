import hashlib
import itertools
import string
import argparse
import time
from utils import (print_info, print_success, print_warning,
                   print_error, print_banner, hash_password, identify_hash)
from analyzer import analyze_hash, analyze_password

def dictionary_attack(target_hash, wordlist_path, algorithm):
    print_info(f"Starting dictionary attack using: {wordlist_path}")
    print_info(f"Algorithm: {algorithm.upper()}")
    print()

    attempts = 0
    start_time = time.time()

    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                word = line.strip()
                attempts += 1
                hashed = hash_password(word, algorithm)

                if attempts % 10000 == 0:
                    print_info(f"Tried {attempts} passwords...")

                if hashed == target_hash:
                    elapsed = time.time() - start_time
                    print()
                    print_success("=" * 55)
                    print_success(f"PASSWORD CRACKED!")
                    print_success(f"Hash:     {target_hash}")
                    print_success(f"Password: {word}")
                    print_success(f"attempts: {attempts}")
                    print_success(f"Time:     {elapsed:.2f} seconds")
                    print_success("=" * 55)
                    return word

    except FileNotFoundError:
        print_error(f"Wordlist not found: {wordlist_path}")
        return None

    elapsed = time.time() - start_time
    print_warning(f"Password not found after {attempts} attempts ({elapsed:.2f}s)")
    return None

def brute_force_attack(target_hash, algorithm, max_length=4, charset="lowercase"):
    charsets = {
        "lowercase": string.ascii_lowercase,
        "uppercase": string.ascii_uppercase,
        "digits": string.digits,
        "alphanum": string.ascii_lowercase + string.digits,
        "all": string.ascii_letters + string.digits + "!@#$%^&*"
    }

    chars = charsets.get(charset, string.ascii_lowercase)
    print_info(f"Starting brute force attack...")
    print_info(f"Algorithm: {algorithm.upper()}")
    print_info(f"Charset: {charset} ({len(chars)} characters)")
    print_info(f"Max length: {max_length}")
    print()

    attempts = 0
    start_time = time.time()

    for length in range(1, max_length + 1):
        print_info(f"Trying length {length}...")
        for combo in itertools.product(chars, repeat=length):
            word = "".join(combo)
            attempts += 1
            hashed = hash_password(word, algorithm)

            if hashed == target_hash:
                elapsed = time.time() - start_time
                print()
                print_success("=" * 55)
                print_success(f"PASSWORD CRACKED!")
                print_success(f"Hash:     {target_hash}")
                print_success(f"Password: {word}")
                print_success(f"Attempts: {attempts}")
                print_success(f"Time:     {elapsed:.2f} seconds")
                print_success("=" * 55)
                return word

    elapsed = time.time() - start_time
    print_warning(f"Password not found after {attempts} attempts ({elapsed:.2f}s)")
    return None

def generate_hash(password, algorithm):
    print_info(f"Generating {algorithm.upper()} hash for: {password}")
    hashed = hash_password(password, algorithm)
    if hashed:
        print_success(f"Hash: {hashed}")
    return hashed

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="Password Cracker & Hash Analyzer"
    )
    subparsers = parser.add_subparsers(dest="command")

    # Analyze password
    analyze_parser = subparsers.add_parser("analyze", help="Analyze password strength and generate hashes")
    analyze_parser.add_argument("password", help="Password to analyze")

    # Crack hash with dictionary
    dict_parser = subparsers.add_parser("dict", help="Dictionary attack on a hash")
    dict_parser.add_argument("hash", help="Target hash to crack")
    dict_parser.add_argument("wordlist", help="Path to wordlist file")
    dict_parser.add_argument("-a", "--algo", default="md5", help="Hash algorithm (default: md5)")

    # Brute force
    brute_parser = subparsers.add_parser("brute", help="Brute force attack on a hash")
    brute_parser.add_argument("hash", help="Target hash to crack")
    brute_parser.add_argument("-a", "--algo", default="md5", help="Hash algorithm (default: md5)")
    brute_parser.add_argument("-l", "--length", type=int, default=4, help="Max password length (default: 4)")
    brute_parser.add_argument("-c", "--charset", default="lowercase",
                               choices=["lowercase", "uppercase", "digits", "alphanum", "all"],
                               help="Character set to use")

    # Generate hash
    gen_parser = subparsers.add_parser("generate", help="Generate hash for a password")
    gen_parser.add_argument("password", help="Password to hash")
    gen_parser.add_argument("-a", "--algo", default="md5", help="Hash algorithm (default: md5)")

    # Identify hash
    id_parser = subparsers.add_parser("identify", help="Identify hash type")
    id_parser.add_argument("hash", help="Hash string to identify")

    args = parser.parse_args()

    if args.command == "analyze":
        analyze_password(args.password)
    elif args.command == "dict":
        analyze_hash(args.hash)
        dictionary_attack(args.hash, args.wordlist, args.algo)
    elif args.command == "brute":
        analyze_hash(args.hash)
        brute_force_attack(args.hash, args.algo, args.length, args.charset)
    elif args.command == "generate":
        generate_hash(args.password, args.algo)
    elif args.command == "identify":
        analyze_hash(args.hash)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()