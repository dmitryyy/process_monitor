#!/bin/bash
#
# Скрипт установки Process Monitor Service
#
set -e

echo "========================================"
echo " Process Monitor Service Installer"
echo "========================================"

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Функция для вывода
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Проверка root
if [ "$EUID" -ne 0 ]; then 
    log_error "Этот скрипт должен быть запущен с правами root"
    exit 1
fi

# Определение дистрибутива
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO=$ID
else
    log_error "Не удалось определить дистрибутив Linux"
    exit 1
fi

log_info "Обнаружен дистрибутив: $DISTRO"

# Установка зависимостей
log_info "Установка зависимостей..."

case $DISTRO in
    ubuntu|debian)
        apt update
        apt install -y build-essential clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config
        ;;
    fedora|rhel|centos)
        dnf install -y gcc-c++ clang llvm libbpf-devel elfutils-libelf-devel zlib-devel pkg-config
        ;;
    arch)
        pacman -S --noconfirm base-devel clang llvm libbpf elfutils zlib pkg-config
        ;;
    *)
        log_warn "Неизвестный дистрибутив. Установите зависимости вручную:"
        echo "  - build-essential / gcc-c++"
        echo "  - clang"
        echo "  - llvm"
        echo "  - libbpf-dev / libbpf-devel"
        echo "  - libelf-dev / elfutils-libelf-devel"
        echo "  - zlib1g-dev / zlib-devel"
        ;;
esac

# Проверка BTF
log_info "Проверка BTF поддержки..."
if [ -s /sys/kernel/btf/vmlinux ]; then
    log_info "BTF поддерживается ✓"
else
    log_warn "BTF не обнаружен. Требуется ядро 5.8+ или CONFIG_DEBUG_INFO_BTF=y"
    log_warn "Сервис может не работать корректно"
fi

# Сборка
log_info "Сборка проекта..."
make clean 2>/dev/null || true
make

if [ ! -f process-monitor ]; then
    log_error "Ошибка сборки"
    exit 1
fi

log_info "Сборка успешна ✓"

# Установка
log_info "Установка бинарного файла..."
install -m 755 process-monitor /usr/local/bin/

log_info "Создание директории данных..."
mkdir -p /var/lib/process-monitor
chmod 755 /var/lib/process-monitor

log_info "Установка systemd сервиса..."
install -m 644 process-monitor.service /etc/systemd/system/

log_info "Перезагрузка systemd..."
systemctl daemon-reload

# Включение сервиса
read -p "Включить автозапуск сервиса? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    systemctl enable process-monitor
    log_info "Автозапуск включен"
fi

read -p "Запустить сервис сейчас? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    systemctl start process-monitor
    sleep 2
    systemctl status process-monitor --no-pager
fi

echo ""
echo "========================================"
echo " Установка завершена!"
echo "========================================"
echo ""
echo "Команды управления:"
echo "  systemctl status process-monitor   - статус"
echo "  systemctl start process-monitor    - запуск"
echo "  systemctl stop process-monitor     - остановка"
echo "  journalctl -u process-monitor -f   - логи"
echo ""
echo "JSON данные:"
echo "  cat /var/lib/process-monitor/processes.json | jq ."
echo ""
