import hashlib
from colorama import Fore, init

init(autoreset=True)

def print_info(msg):
    print(Fore.CYAN + "[*] " + msg)

def print_success(msg):
    print(Fore.GREEN + "[+] " + msg)

def print_warning(msg):
    print(Fore.YELLOW + "[!] " + msg)

def print_error(msg):
    print(Fore.RED + "[-] " + msg)

def print_banner():
    banner = """
    ██████╗  █████╗ ███████╗███████╗    ██████╗ ██████╗  █████╗  ██████╗██╗  ██╗
    ██╔══██╗██╔══██╗██╔════╝██╔════╝    ██╔══██╗██╔══██╗██╔══██╗██╔════╝██║ ██╔╝
    ██████╔╝███████║███████╗███████╗    ██║  ██║██████╔╝███████║██║     █████╔╝ 
    ██╔═══╝ ██╔══██║╚════██║╚════██║    ██║  ██║██╔══██╗██╔══██║██║     ██╔═██╗ 
    ██║     ██║  ██║███████║███████║    ██████╔╝██║  ██║██║  ██║╚██████╗██║  ██╗
    ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝    ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
    """
    print(Fore.RED + banner)
    print(Fore.YELLOW + "    Password Cracker & Hash Analyzer")
    print(Fore.YELLOW + "    For authorized testing and education only\n")

def hash_password(password, algorithm):
    try:
        h = hashlib.new(algorithm)
        h.update(password.encode("utf-8"))
        return h.hexdigest()
    except ValueError:
        print_error(f"Unsupported algorithm: {algorithm}")
        return None

def identify_hash(hash_string):
    length = len(hash_string)
    hash_map = {
        32: "MD5",
        40: "SHA1",
        56: "SHA224",
        64: "SHA256",
        96: "SHA384",
        128: "SHA512"
    }
    return hash_map.get(length, "Unknown")

def check_password_strength(password):
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Too short — use at least 8 characters")

    if len(password) >= 12:
        score += 1

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add uppercase letters")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add lowercase letters")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add numbers")

    if any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
        score += 1
    else:
        feedback.append("Add special characters (!@#$%^&*)")

    if score <= 2:
        strength = "WEAK"
        color = Fore.RED
    elif score <= 4:
        strength = "MODERATE"
        color = Fore.YELLOW
    else:
        strength = "STRONG"
        color = Fore.GREEN

    return strength, score, feedback, color