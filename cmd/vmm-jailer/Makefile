ifeq ($(origin CC),default)
CC := $(shell command -v musl-gcc 2>/dev/null || echo cc)
endif

# Probe the complete static link, not just a libc.a for some other ABI.
STATIC ?= $(shell echo 'int main(void) { return 0; }' | $(CC) -x c - -static -o /dev/null 2>/dev/null && echo 1)

vmm-jailer: main.c Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -Werror $(if $(filter 1,$(STATIC)),-static) -s $(LDFLAGS) -o $@ $<

.PHONY: clean
clean:
	$(RM) vmm-jailer
