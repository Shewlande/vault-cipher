CC = clang
CFLAGS = -Wall -Wextra -O2 -std=c11
TARGET = vault-cipher

all: $(TARGET)

$(TARGET): vault_cipher.c
	$(CC) $(CFLAGS) vault_cipher.c -o $(TARGET)

test: $(TARGET)
	./$(TARGET) --self-test

clean:
	rm -f $(TARGET) *.vault *.tmp
