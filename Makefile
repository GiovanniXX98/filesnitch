CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

SENSOR_SRC = engine/filesnitch_sensor.c
SENSOR_BIN = bin/filesnitch-sensor

.PHONY: all clean run run-root test install-desktop

all: $(SENSOR_BIN)
	chmod +x filesnitch filesnitch-root-daemon

$(SENSOR_BIN): $(SENSOR_SRC)
	@mkdir -p bin
	rm -f $(SENSOR_BIN)
	$(CC) $(CFLAGS) -o $(SENSOR_BIN) $(SENSOR_SRC)

run: all
	./filesnitch

run-root: all
	sudo ./filesnitch-root-daemon &
	./filesnitch

test: all
	python3 -m unittest discover -s tests -v

install-desktop: all
	@mkdir -p ~/.local/share/applications
	@printf "[Desktop Entry]\nName=FileSnitch\nComment=Monitor Processi, Cartelle, Workspace AI & Gatekeeper Root\nExec=$(CURDIR)/filesnitch\nIcon=security-high\nTerminal=false\nType=Application\nCategories=System;Security;Monitor;\n" > ~/.local/share/applications/filesnitch.desktop
	@echo "Lanciatore Desktop installato in ~/.local/share/applications/filesnitch.desktop"

clean:
	rm -f $(SENSOR_BIN)
