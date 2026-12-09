CC = gcc
CFLAGS = -O2 -Wall -Wextra -fPIC
TARGET = lorawan_crypto.so

all: $(TARGET)

$(TARGET): lorawan_crypto.c
	$(CC) $(CFLAGS) -shared -o $@ $^

clean:
	rm -f $(TARGET)
