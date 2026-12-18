
CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2
INCLUDE = -Iinclude

SOURCES = src/main.c \
          src/constants.c \
          src/permutation.c \
          src/initialization.c \
          src/associated_data.c \
          src/plaintext.c \
          src/finalization.c \
          src/decryption.c \
          src/kat.c \

TARGET = ascon

all:
	$(CC) $(CFLAGS) $(INCLUDE) $(SOURCES) -o $(TARGET)

run: all
	./$(TARGET)

clean:
	rm -f $(TARGET)
