CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lpsapi -ltdh -ladvapi32 -lkernel32

SRC = src/main.c \
      src/scanner.c \
      src/etw.c \
      src/relatorio.c

OBJ = $(SRC:src/%.c=obj/%.o)

TARGET = larva.exe

all: obj $(TARGET)

obj:
	mkdir -p obj

$(TARGET): $(OBJ)
	$(CC) $(OBJ) $(LDFLAGS) -o $@

obj/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf obj $(TARGET)

.PHONY: all clean
