# Makefile для Process Monitor Service

CXX = clang++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -g
LDFLAGS = -lbpf -lelf -lz

# Пути к заголовкам BPF
BPF_INCLUDES = -I/usr/include/bpf -I/usr/include

# Цели
TARGET = process-monitor
BPF_OBJ = process_monitor.bpf.o

.PHONY: all clean install uninstall test

all: $(TARGET)

# Компиляция BPF программы
$(BPF_OBJ): process_monitor.bpf.c
	@echo "[COMPILE] eBPF program..."
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
		$(BPF_INCLUDES) \
		-c $< -o $@

# Компиляция основной программы
$(TARGET): process_monitor.cpp
	@echo "[COMPILE] C++ main program..."
	$(CXX) $(CXXFLAGS) $(BPF_INCLUDES) $< -o $@ $(LDFLAGS)
	@echo "[OK] Build complete: $@"

# Установка
install: $(TARGET)
	@echo "[INSTALL] Installing service..."
	install -m 755 $(TARGET) /usr/local/bin/
	mkdir -p /var/lib/process-monitor
	install -m 644 process-monitor.service /etc/systemd/system/
	systemctl daemon-reload
	@echo "[OK] Service installed. Run: systemctl enable --now process-monitor"

# Удаление
uninstall:
	@echo "[UNINSTALL] Removing service..."
	systemctl stop process-monitor || true
	systemctl disable process-monitor || true
	rm -f /usr/local/bin/$(TARGET)
	rm -f /etc/systemd/system/process-monitor.service
	rm -rf /var/lib/process-monitor
	systemctl daemon-reload
	@echo "[OK] Service removed."

# Тест
test: $(TARGET)
	@echo "[TEST] Running with sudo..."
	sudo ./$(TARGET) -o /tmp/process_monitor_test.json -i 5

# Очистка
clean:
	rm -f $(TARGET) $(BPF_OBJ) /tmp/process_monitor.bpf.c /tmp/process_monitor.bpf.o
	@echo "[CLEAN] Build artifacts removed."

# Показать зависимости
deps:
	@echo "Required packages:"
	@echo "  Ubuntu/Debian: sudo apt install libbpf-dev clang llvm libelf-dev zlib1g-dev"
	@echo "  Fedora/RHEL:   sudo dnf install libbpf-devel clang llvm elfutils-libelf-devel zlib-devel"
	@echo "  Arch Linux:    sudo pacman -S libbpf clang llvm elfutils zlib"
