"""
QR Code Generator for Tickets
Encodes encrypted ticket data into QR codes
"""

import qrcode
import os
from io import BytesIO
import base64
from PIL import Image

def generate_qr_code(data, filename=None):
    """
    Generate QR code from encrypted ticket data
    
    Args:
        data: Encrypted ticket data to encode
        filename: Optional file path to save QR code
    
    Returns:
        base64 encoded QR code image (for web display)
    
    Security Concept:
        - QR Code encoding for portability
        - Contains encrypted + signed ticket data
        - Scannable for verification
    """
    # Create QR code instance
    qr = qrcode.QRCode(
        version=1,  # Controls size (1 is smallest)
        error_correction=qrcode.constants.ERROR_CORRECT_H,  # High error correction
        box_size=10,
        border=4,
    )
    
    # Add data
    qr.add_data(data)
    qr.make(fit=True)
    
    # Create image
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Save to file if filename provided
    if filename:
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        img.save(filename)
    
    # Convert to base64 for web display
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    
    return img_str

def decode_qr_code(image_path):
    """
    Decode QR code from image file
    
    Args:
        image_path: Path to QR code image
    
    Returns:
        Decoded data string
    """
    try:
        from pyzbar.pyzbar import decode
        img = Image.open(image_path)
        decoded_objects = decode(img)
        
        if decoded_objects:
            return decoded_objects[0].data.decode('utf-8')
        else:
            return None
    except Exception as e:
        print(f"Error decoding QR code: {e}")
        return None

if __name__ == "__main__":
    print("=== QR Code Generation Test ===\n")
    
    # Sample encrypted ticket data
    ticket_data = "ENC:AaBbCc123456...==|SIG:XxYyZz789...==|HASH:1a2b3c..."
    
    print("Generating QR code...")
    qr_base64 = generate_qr_code(ticket_data, "test_qr.png")
    
    print(f"✅ QR code generated")
    print(f"Base64 (first 50 chars): {qr_base64[:50]}...")
    print(f"Saved to: test_qr.png")
