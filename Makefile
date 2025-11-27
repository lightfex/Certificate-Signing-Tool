# Makefile for Certificate Signing Tool with PKCS#11 Support

CC = gcc
CFLAGS = -Wall -Wextra -O2
LDFLAGS = -lssl -lcrypto -ldl

TARGET = sign_cert
SOURCE = sign_cert.c

.PHONY: all clean install

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCE) $(LDFLAGS)
	@echo ""
	@echo "Build successful!"
	@echo "Run './$(TARGET) --help' for usage information"

clean:
	rm -f $(TARGET)
	@echo "Cleaned build files"

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/
	@echo "Installed to /usr/local/bin/$(TARGET)"

uninstall:
	rm -f /usr/local/bin/$(TARGET)
	@echo "Uninstalled $(TARGET)"
