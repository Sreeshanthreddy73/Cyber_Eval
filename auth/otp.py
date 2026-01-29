"""
OTP (One-Time Password) Module
Implements time-based OTP for Multi-Factor Authentication
"""

import random
import string
from datetime import datetime, timedelta

def generate_otp(length=6):
    """
    Generate a random numeric OTP
    
    Args:
        length: Length of OTP (default 6 digits)
    
    Returns:
        String containing random digits
    
    Security Concept:
        - One-Time Password (OTP)
        - Time-limited validity
        - Out-of-band verification
    """
    digits = string.digits
    return ''.join(random.choice(digits) for _ in range(length))

def get_otp_expiry(minutes=5):
    """
    Get OTP expiration timestamp
    
    Args:
        minutes: Validity period in minutes (default 5)
    
    Returns:
        Expiration datetime string
    """
    expiry_time = datetime.now() + timedelta(minutes=minutes)
    return expiry_time.strftime('%Y-%m-%d %H:%M:%S')

def is_otp_expired(expiry_time_str):
    """
    Check if OTP has expired
    
    Args:
        expiry_time_str: Expiration time as string
    
    Returns:
        True if expired, False otherwise
    """
    try:
        expiry_time = datetime.strptime(expiry_time_str, '%Y-%m-%d %H:%M:%S')
        return datetime.now() > expiry_time
    except:
        return True

if __name__ == "__main__":
    print("=== OTP Generation Test ===\n")
    
    otp = generate_otp()
    print(f"Generated OTP: {otp}")
    
    expiry = get_otp_expiry(5)
    print(f"Expiry Time: {expiry}")
    
    is_expired = is_otp_expired(expiry)
    print(f"Is Expired: {is_expired}")
    
    # Test expired OTP
    past_time = "2026-01-01 00:00:00"
    is_expired_past = is_otp_expired(past_time)
    print(f"Is Past Time Expired: {is_expired_past}")
