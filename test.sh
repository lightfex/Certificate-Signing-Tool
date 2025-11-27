#!/bin/bash

# Test script for certificate signing with YubiKey
# This script demonstrates the complete workflow

set -e

echo "=================================="
echo "Certificate Signing Test Script"
echo "=================================="
echo ""

# Configuration
PKCS11_MODULE="${PKCS11_MODULE:-/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so}"
KEY_ID="${KEY_ID:-01}"
PIN="${PIN}"
DAYS=365

echo "Configuration:"
echo "  PKCS#11 Module: $PKCS11_MODULE"
echo "  Key ID: $KEY_ID"
echo "  Certificate validity: $DAYS days"
echo ""

# Check if sign_cert exists
if [ ! -f "./sign_cert" ]; then
    echo "Error: sign_cert not found. Please run 'make' first."
    exit 1
fi

# Check if CA certificate exists
if [ ! -f "ca.crt" ]; then
    echo "Error: ca.crt not found."
    echo "Please provide CA certificate file or generate one."
    exit 1
fi

echo "Step 1: Creating test server key and CSR..."
openssl req -new -newkey rsa:2048 -nodes \
    -keyout test_server.key \
    -out test_server.csr \
    -subj "/CN=test.example.com/O=Test Company/OU=IT Department/C=CN" \
    2>/dev/null

if [ $? -eq 0 ]; then
    echo "  ✓ CSR created successfully: test_server.csr"
else
    echo "  ✗ Failed to create CSR"
    exit 1
fi

echo ""
echo "Step 2: Creating extension configuration file..."
cat > test_server.ext << EOF
[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = nonRepudiation, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = test.example.com
DNS.2 = www.test.example.com
DNS.3 = *.test.example.com
EOF

if [ $? -eq 0 ]; then
    echo "  ✓ Extension file created: test_server.ext"
else
    echo "  ✗ Failed to create extension file"
    exit 1
fi

echo ""
echo "Step 3: Signing certificate with YubiKey..."

# Build the command
CMD="./sign_cert -in test_server.csr -CA ca.crt -out test_server.crt"
CMD="$CMD -pkcs11 $PKCS11_MODULE -keyid $KEY_ID -days $DAYS"
CMD="$CMD -extfile test_server.ext"

if [ -n "$PIN" ]; then
    CMD="$CMD -pin $PIN"
fi

echo "Executing: $CMD"
echo ""

# Execute the command
eval $CMD

if [ $? -eq 0 ]; then
    echo ""
    echo "  ✓ Certificate signed successfully: test_server.crt"
else
    echo ""
    echo "  ✗ Certificate signing failed"
    exit 1
fi

echo ""
echo "Step 4: Verifying the generated certificate..."
echo ""
echo "Certificate details:"
echo "-------------------"
openssl x509 -in test_server.crt -text -noout | grep -A 2 "Subject:"
openssl x509 -in test_server.crt -text -noout | grep -A 2 "Issuer:"
openssl x509 -in test_server.crt -text -noout | grep -A 1 "Validity"
openssl x509 -in test_server.crt -text -noout | grep -A 5 "Subject Alternative Name"

echo ""
echo "Step 5: Verifying certificate signature..."
openssl verify -CAfile ca.crt test_server.crt

if [ $? -eq 0 ]; then
    echo ""
    echo "=================================="
    echo "✓ All tests passed successfully!"
    echo "=================================="
    echo ""
    echo "Generated files:"
    echo "  - test_server.key: Server private key"
    echo "  - test_server.csr: Certificate signing request"
    echo "  - test_server.crt: Signed certificate"
    echo "  - test_server.ext: Extension configuration"
    echo ""
else
    echo ""
    echo "✗ Certificate verification failed"
    exit 1
fi

echo "You can view the full certificate with:"
echo "  openssl x509 -in test_server.crt -text -noout"
echo ""
