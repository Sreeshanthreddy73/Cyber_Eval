"""
Email OTP Service
Sends OTP via email using SMTP over TLS
Implements Out-of-Band verification for MFA
"""

import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Email configuration - loaded from environment variables
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = os.getenv("SENDER_EMAIL")
SENDER_PASSWORD = os.getenv("SENDER_PASSWORD")

def send_otp_email(recipient_email, otp_code, username):
    """
    Send OTP via email using SMTP over TLS
    
    Args:
        recipient_email: Recipient's email address
        otp_code: OTP code to send
        username: Username for personalization
    
    Returns:
        True if sent successfully, False otherwise
    
    Security Concepts:
        - Out-of-Band Verification (separate channel)
        - TLS encryption (SMTP over TLS)
        - Multi-Factor Authentication
    """
    try:
        # Create message
        message = MIMEMultipart("alternative")
        message["Subject"] = "🔐 Your Secure Event Registration OTP"
        message["From"] = SENDER_EMAIL
        message["To"] = recipient_email
        
        # HTML email body
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    padding: 20px;
                    margin: 0;
                }}
                .container {{
                    max-width: 600px;
                    margin: 0 auto;
                    background: white;
                    border-radius: 15px;
                    padding: 40px;
                    box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                }}
                .header {{
                    text-align: center;
                    margin-bottom: 30px;
                }}
                .header h1 {{
                    color: #667eea;
                    margin: 0;
                    font-size: 28px;
                }}
                .otp-box {{
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    padding: 30px;
                    border-radius: 10px;
                    text-align: center;
                    margin: 20px 0;
                }}
                .otp-code {{
                    font-size: 48px;
                    font-weight: bold;
                    letter-spacing: 10px;
                    margin: 10px 0;
                }}
                .info {{
                    color: #666;
                    font-size: 14px;
                    text-align: center;
                    margin-top: 20px;
                }}
                .warning {{
                    background: #fff3cd;
                    border-left: 4px solid #ffc107;
                    padding: 15px;
                    margin-top: 20px;
                    border-radius: 5px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🔐 Secure Event Registration</h1>
                    <p>Two-Factor Authentication</p>
                </div>
                
                <p>Hello <strong>{username}</strong>,</p>
                
                <p>You have requested to log in to your account. Please use the following One-Time Password (OTP) to complete your authentication:</p>
                
                <div class="otp-box">
                    <div>Your OTP Code:</div>
                    <div class="otp-code">{otp_code}</div>
                </div>
                
                <div class="info">
                    <p>⏰ This OTP will expire in <strong>5 minutes</strong></p>
                    <p>🔒 For security, never share this code with anyone</p>
                </div>
                
                <div class="warning">
                    <strong>⚠️ Security Notice:</strong><br>
                    If you did not request this OTP, please ignore this email and ensure your account is secure.
                </div>
                
                <p style="margin-top: 30px; color: #999; font-size: 12px; text-align: center;">
                    This is an automated message from the Secure Event Registration System<br>
                    Cryptographic Security Project © 2026
                </p>
            </div>
        </body>
        </html>
        """
        
        # Attach HTML content
        html_part = MIMEText(html_content, "html")
        message.attach(html_part)
        
        # Connect to SMTP server with TLS
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()  # Upgrade to TLS
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.send_message(message)
        
        print(f"✅ OTP email sent to {recipient_email}")
        return True
        
    except Exception as e:
        print(f"❌ Failed to send OTP email: {str(e)}")
        return False

def send_welcome_email(recipient_email, username, role):
    """
    Send welcome email after successful registration
    
    Args:
        recipient_email: User's email
        username: Username
        role: User role (Admin/Organizer/Attendee)
    
    Returns:
        True if sent successfully
    """
    try:
        message = MIMEMultipart("alternative")
        message["Subject"] = "🎉 Welcome to Secure Event Registration!"
        message["From"] = SENDER_EMAIL
        message["To"] = recipient_email
        
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    padding: 20px;
                }}
                .container {{
                    max-width: 600px;
                    margin: 0 auto;
                    background: white;
                    border-radius: 15px;
                    padding: 40px;
                    box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                }}
                h1 {{
                    color: #667eea;
                    text-align: center;
                }}
                .role-badge {{
                    display: inline-block;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    padding: 10px 20px;
                    border-radius: 20px;
                    font-weight: bold;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>🎉 Welcome to Secure Event Registration!</h1>
                
                <p>Hello <strong>{username}</strong>,</p>
                
                <p>Your account has been successfully created with the following details:</p>
                
                <ul>
                    <li><strong>Username:</strong> {username}</li>
                    <li><strong>Email:</strong> {recipient_email}</li>
                    <li><strong>Role:</strong> <span class="role-badge">{role}</span></li>
                </ul>
                
                <p><strong>Security Features Enabled:</strong></p>
                <ul>
                    <li>🔐 SHA-256 Password Hashing with Salt</li>
                    <li>📧 Email-based OTP (Two-Factor Authentication)</li>
                    <li>🎫 Encrypted Ticket Generation (for Attendees)</li>
                    <li>✍️ Digital Signature Verification</li>
                </ul>
                
                <p style="margin-top: 30px;">You can now log in and start using the system!</p>
                
                <p style="color: #999; font-size: 12px; text-align: center; margin-top: 40px;">
                    Secure Event Registration System © 2026
                </p>
            </div>
        </body>
        </html>
        """
        
        html_part = MIMEText(html_content, "html")
        message.attach(html_part)
        
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.send_message(message)
        
        print(f"✅ Welcome email sent to {recipient_email}")
        return True
        
    except Exception as e:
        print(f"❌ Failed to send welcome email: {str(e)}")
        return False

if __name__ == "__main__":
    # Test email sending (will only work with valid credentials)
    print("=== Email Service Test ===")
    print("Note: Configure credentials in .env file")
    print("\nFor Gmail:")
    print("1. Enable 2-Step Verification")
    print("2. Generate App Password")
    print("3. Add SENDER_EMAIL and SENDER_PASSWORD to .env file")
