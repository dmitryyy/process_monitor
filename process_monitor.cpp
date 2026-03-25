/**
 * Process Monitor Service - C++ сервис мониторинга процессов с использованием eBPF
 * 
 * Архитектура:
 * 1. При запуске: полное сканирование /proc для получения текущих процессов
 * 2. Во время работы: eBPF отслеживает fork/exec/exit через tracepoints
 * 3. Хранение: in-memory база с возможностью экспорта в JSON
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <memory>
#include <chrono>
#include <thread>
#include <atomic>
#include <filesystem>
#include <algorithm>
#include <cstring>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

namespace fs = std::filesystem;

// ============================================================================
// Структуры данных процесса
// ============================================================================

struct ProcessInfo {
    pid_t pid;
    pid_t ppid;
    std::string name;
    std::string cmdline;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point last_update;
    bool is_alive;
    
    // Дочерние процессы
    std::set<pid_t> children;
    
    ProcessInfo() : pid(0), ppid(0), is_alive(true) {
        start_time = std::chrono::system_clock::now();
        last_update = start_time;
    }
};

// Событие от eBPF
struct ProcessEvent {
    int event_type;  // 0=fork, 1=exec, 2=exit
    pid_t pid;
    pid_t ppid;
    char comm[16];
    char filename[256];
};

// ============================================================================
// Менеджер процессов (thread-safe)
// ============================================================================

class ProcessManager {
private:
    std::map<pid_t, ProcessInfo> processes_;
    std::mutex mutex_;
    
public:
    // Добавить или обновить процесс
    void addOrUpdateProcess(const ProcessInfo& info) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        processes_[info.pid] = info;
        
        // Добавить себя в список детей родителя
        if (info.ppid > 0 && processes_.count(info.ppid)) {
            processes_[info.ppid].children.insert(info.pid);
        }
    }
    
    // Обновить дочерний процесс
    void addChild(pid_t ppid, pid_t child_pid) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (processes_.count(ppid)) {
            processes_[ppid].children.insert(child_pid);
        }
    }
    
    // Отметить процесс как завершённый
    void markAsDead(pid_t pid) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (processes_.count(pid)) {
            processes_[pid].is_alive = false;
            processes_[pid].last_update = std::chrono::system_clock::now();
            
            // Удалить из детей родителя
            pid_t ppid = processes_[pid].ppid;
            if (processes_.count(ppid)) {
                processes_[ppid].children.erase(pid);
            }
        }
    }
    
    // Обновить имя и cmdline (при exec)
    void updateExecInfo(pid_t pid, const std::string& name, const std::string& cmdline) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (processes_.count(pid)) {
            processes_[pid].name = name;
            processes_[pid].cmdline = cmdline;
            processes_[pid].last_update = std::chrono::system_clock::now();
        }
    }
    
    // Получить информацию о процессе
    bool getProcess(pid_t pid, ProcessInfo& info) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (processes_.count(pid)) {
            info = processes_[pid];
            return true;
        }
        return false;
    }
    
    // Получить всех детей процесса
    std::vector<pid_t> getChildren(pid_t pid) {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<pid_t> result;
        if (processes_.count(pid)) {
            for (pid_t child : processes_[pid].children) {
                if (processes_[child].is_alive) {
                    result.push_back(child);
                }
            }
        }
        return result;
    }
    
    // Экспорт в JSON
    std::string toJson() {
        std::lock_guard<std::mutex> lock(mutex_);
        std::ostringstream oss;
        oss << "{\n  \"processes\": [\n";
        
        bool first = true;
        for (const auto& [pid, info] : processes_) {
            if (!first) oss << ",\n";
            first = false;
            
            oss << "    {\n";
            oss << "      \"pid\": " << info.pid << ",\n";
            oss << "      \"ppid\": " << info.ppid << ",\n";
            oss << "      \"name\": \"" << escapeJson(info.name) << "\",\n";
            oss << "      \"cmdline\": \"" << escapeJson(info.cmdline) << "\",\n";
            oss << "      \"is_alive\": " << (info.is_alive ? "true" : "false") << ",\n";
            oss << "      \"children\": [";
            
            bool first_child = true;
            for (pid_t child : info.children) {
                if (!first_child) oss << ", ";
                first_child = false;
                oss << child;
            }
            oss << "]\n";
            oss << "    }";
        }
        
        oss << "\n  ]\n}\n";
        return oss.str();
    }
    
    // Статистика
    size_t getTotalCount() {
        std::lock_guard<std::mutex> lock(mutex_);
        return processes_.size();
    }
    
    size_t getAliveCount() {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t count = 0;
        for (const auto& [pid, info] : processes_) {
            if (info.is_alive) count++;
        }
        return count;
    }
    
private:
    std::string escapeJson(const std::string& s) {
        std::string result;
        for (char c : s) {
            switch (c) {
                case '"': result += "\\\""; break;
                case '\\': result += "\\\\"; break;
                case '\n': result += "\\n"; break;
                case '\r': result += "\\r"; break;
                case '\t': result += "\\t"; break;
                default:
                    if (c >= 0 && c < 32) {
                        char buf[8];
                        snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char)c);
                        result += buf;
                    } else {
                        result += c;
                    }
            }
        }
        return result;
    }
};

// ============================================================================
// Парсинг /proc файловой системы
// ============================================================================

class ProcParser {
public:
    // Прочитать cmdline процесса
    static std::string readCmdline(pid_t pid) {
        std::string path = "/proc/" + std::to_string(pid) + "/cmdline";
        std::ifstream file(path);
        if (!file.is_open()) return "";
        
        std::string cmdline, arg;
        while (std::getline(file, arg, '\0')) {
            if (!cmdline.empty()) cmdline += " ";
            cmdline += arg;
        }
        return cmdline;
    }
    
    // Прочитать comm (имя процесса)
    static std::string readComm(pid_t pid) {
        std::string path = "/proc/" + std::to_string(pid) + "/comm";
        std::ifstream file(path);
        if (!file.is_open()) return "";
        
        std::string comm;
        std::getline(file, comm);
        // Удаляем trailing newline
        while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r')) {
            comm.pop_back();
        }
        return comm;
    }
    
    // Прочитать stat для получения ppid
    static bool readStat(pid_t pid, pid_t& ppid, unsigned long long& starttime) {
        std::string path = "/proc/" + std::to_string(pid) + "/stat";
        std::ifstream file(path);
        if (!file.is_open()) return false;
        
        std::string line;
        std::getline(file, line);
        
        // Формат /proc/[pid]/stat:
        // pid (comm) state ppid pgrp session tty_nr tpgid flags ...
        // comm может содержать пробелы и скобки, поэтому парсим аккуратно
        
        size_t start = line.find('(');
        size_t end = line.rfind(')');
        if (start == std::string::npos || end == std::string::npos) return false;
        
        std::string after_comm = line.substr(end + 2);
        std::istringstream iss(after_comm);
        
        char state;
        iss >> state >> ppid;
        
        // Пропускаем поля до starttime (поле 22, индекс 21)
        unsigned long long tmp;
        for (int i = 0; i < 18; i++) {
            iss >> tmp;
        }
        iss >> starttime;
        
        return true;
    }
    
    // Получить все PID из /proc
    static std::vector<pid_t> getAllPids() {
        std::vector<pid_t> pids;
        
        try {
            for (const auto& entry : fs::directory_iterator("/proc")) {
                if (!entry.is_directory()) continue;
                
                std::string name = entry.path().filename().string();
                if (name.empty() || !std::isdigit(name[0])) continue;
                
                try {
                    pid_t pid = std::stoi(name);
                    pids.push_back(pid);
                } catch (...) {
                    // Не число, пропускаем
                }
            }
        } catch (const fs::filesystem_error& e) {
            std::cerr << "Error reading /proc: " << e.what() << std::endl;
        }
        
        return pids;
    }
    
    // Полное сканирование /proc
    static void scanAllProcesses(ProcessManager& manager) {
        std::cout << "[INFO] Starting initial /proc scan..." << std::endl;
        
        auto pids = getAllPids();
        std::cout << "[INFO] Found " << pids.size() << " process entries" << std::endl;
        
        for (pid_t pid : pids) {
            ProcessInfo info;
            info.pid = pid;
            
            unsigned long long starttime;
            if (!readStat(pid, info.ppid, starttime)) {
                continue;  // Процесс уже завершился
            }
            
            info.name = readComm(pid);
            info.cmdline = readCmdline(pid);
            info.is_alive = true;
            
            manager.addOrUpdateProcess(info);
        }
        
        std::cout << "[INFO] Initial scan complete. " 
                  << "Tracking " << manager.getTotalCount() << " processes." << std::endl;
    }
};

// ============================================================================
// eBPF программа (встроена как строка)
// ============================================================================

const char* bpf_program = R"(
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct event_t {
    int event_type;  // 0=fork, 1=exec, 2=exit
    u32 pid;
    u32 ppid;
    char comm[16];
    char filename[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// Tracepoint: sched/sched_process_fork
SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct trace_event_raw_sched_process_fork *ctx) {
    struct event_t *event;
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;
    
    event->event_type = 0;  // fork
    event->pid = ctx->child_pid;
    event->ppid = ctx->parent_pid;
    bpf_probe_read_kernel_str(event->comm, sizeof(event->comm), ctx->child_comm);
    event->filename[0] = '\0';
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

// Tracepoint: syscalls/sys_enter_execve
SEC("tracepoint/syscalls/sys_enter_execve")
int tp_exec(struct trace_event_raw_sys_enter *ctx) {
    struct event_t *event;
    const char *filename;
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;
    
    event->event_type = 1;  // exec
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = 0;  // Будет заполнено в userspace
    
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    
    filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(event->filename, sizeof(event->filename), filename);
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

// Tracepoint: sched/sched_process_exit
SEC("tracepoint/sched/sched_process_exit")
int tp_exit(struct trace_event_raw_sched_process_exit *ctx) {
    struct event_t *event;
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;
    
    event->event_type = 2;  // exit
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = 0;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    event->filename[0] = '\0';
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
)";

// ============================================================================
// eBPF Manager
// ============================================================================

class BpfManager {
private:
    struct bpf_object* obj_;
    struct bpf_program* prog_fork_;
    struct bpf_program* prog_exec_;
    struct bpf_program* prog_exit_;
    struct ring_buffer* ringbuf_;
    int ringbuf_fd_;
    
    ProcessManager& process_manager_;
    std::atomic<bool> running_;
    
public:
    BpfManager(ProcessManager& pm) 
        : obj_(nullptr), ringbuf_(nullptr), process_manager_(pm), running_(false) {}
    
    ~BpfManager() {
        stop();
        if (ringbuf_) ring_buffer__free(ringbuf_);
        if (obj_) bpf_object__close(obj_);
    }
    
    bool init() {
        // Создаём временный файл с BPF программой
        const char* tmp_file = "/tmp/process_monitor.bpf.c";
        std::ofstream out(tmp_file);
        out << bpf_program;
        out.close();
        
        std::cout << "[INFO] Compiling eBPF program..." << std::endl;
        
        // Компилируем BPF программу
        std::string cmd = "clang -g -O2 -target bpf -D__TARGET_ARCH_x86 ";
        cmd += "-I/usr/include/bpf -I/usr/include ";
        cmd += "-c " + std::string(tmp_file) + " -o /tmp/process_monitor.bpf.o 2>&1";
        
        FILE* pipe = popen(cmd.c_str(), "r");
        if (!pipe) {
            std::cerr << "[ERROR] Failed to compile BPF program" << std::endl;
            return false;
        }
        
        char buffer[256];
        while (fgets(buffer, sizeof(buffer), pipe)) {
            std::cerr << "[CLANG] " << buffer;
        }
        pclose(pipe);
        
        // Открываем BPF объект
        obj_ = bpf_object__open_file("/tmp/process_monitor.bpf.o", nullptr);
        if (libbpf_get_error(obj_)) {
            std::cerr << "[ERROR] Failed to open BPF object" << std::endl;
            return false;
        }
        
        // Загружаем BPF программу в ядро
        if (bpf_object__load(obj_)) {
            std::cerr << "[ERROR] Failed to load BPF object" << std::endl;
            return false;
        }
        
        std::cout << "[INFO] eBPF program loaded successfully" << std::endl;
        
        // Находим программы
        prog_fork_ = bpf_object__find_program_by_name(obj_, "tp_fork");
        prog_exec_ = bpf_object__find_program_by_name(obj_, "tp_exec");
        prog_exit_ = bpf_object__find_program_by_name(obj_, "tp_exit");
        
        if (!prog_fork_ || !prog_exec_ || !prog_exit_) {
            std::cerr << "[ERROR] Failed to find BPF programs" << std::endl;
            return false;
        }
        
        // Прикрепляем tracepoints
        if (bpf_program__attach(prog_fork_) == nullptr) {
            std::cerr << "[ERROR] Failed to attach fork tracepoint" << std::endl;
            return false;
        }
        
        if (bpf_program__attach(prog_exec_) == nullptr) {
            std::cerr << "[ERROR] Failed to attach exec tracepoint" << std::endl;
            return false;
        }
        
        if (bpf_program__attach(prog_exit_) == nullptr) {
            std::cerr << "[ERROR] Failed to attach exit tracepoint" << std::endl;
            return false;
        }
        
        // Находим ring buffer map
        struct bpf_map* events_map = bpf_object__find_map_by_name(obj_, "events");
        if (!events_map) {
            std::cerr << "[ERROR] Failed to find events map" << std::endl;
            return false;
        }
        
        ringbuf_fd_ = bpf_map__fd(events_map);
        
        std::cout << "[INFO] eBPF tracepoints attached successfully" << std::endl;
        return true;
    }
    
    void start() {
        running_ = true;
        
        // Создаём ring buffer callback
        ringbuf_ = ring_buffer__new(ringbuf_fd_, 
            [](void* ctx, void* data, size_t size) -> int {
                BpfManager* self = static_cast<BpfManager*>(ctx);
                return self->handleEvent(data, size);
            }, 
            this, nullptr);
        
        if (!ringbuf_) {
            std::cerr << "[ERROR] Failed to create ring buffer" << std::endl;
            return;
        }
        
        std::cout << "[INFO] eBPF event loop started" << std::endl;
        
        // Основной цикл обработки событий
        while (running_) {
            int err = ring_buffer__poll(ringbuf_, 100 /* timeout ms */);
            if (err < 0 && err != -EINTR) {
                std::cerr << "[ERROR] Ring buffer poll error: " << err << std::endl;
                break;
            }
        }
    }
    
    void stop() {
        running_ = false;
    }
    
private:
    int handleEvent(void* data, size_t size) {
        if (size < sizeof(ProcessEvent)) {
            return 0;
        }
        
        ProcessEvent* event = static_cast<ProcessEvent*>(data);
        
        switch (event->event_type) {
            case 0:  // fork
                handleFork(event);
                break;
            case 1:  // exec
                handleExec(event);
                break;
            case 2:  // exit
                handleExit(event);
                break;
        }
        
        return 0;
    }
    
    void handleFork(ProcessEvent* event) {
        std::cout << "[FORK] PID=" << event->pid 
                  << " PPID=" << event->ppid 
                  << " COMM=" << event->comm << std::endl;
        
        ProcessInfo info;
        info.pid = event->pid;
        info.ppid = event->ppid;
        info.name = event->comm;
        info.cmdline = "";  // Будет заполнено при exec или позже
        info.is_alive = true;
        
        process_manager_.addOrUpdateProcess(info);
        process_manager_.addChild(event->ppid, event->pid);
    }
    
    void handleExec(ProcessEvent* event) {
        std::cout << "[EXEC] PID=" << event->pid 
                  << " FILE=" << event->filename << std::endl;
        
        // Получаем дополнительную информацию из /proc
        std::string cmdline = ProcParser::readCmdline(event->pid);
        
        process_manager_.updateExecInfo(event->pid, event->filename, cmdline);
    }
    
    void handleExit(ProcessEvent* event) {
        std::cout << "[EXIT] PID=" << event->pid 
                  << " COMM=" << event->comm << std::endl;
        
        process_manager_.markAsDead(event->pid);
    }
};

// ============================================================================
// Сервис (daemon)
// ============================================================================

std::atomic<bool> g_running(true);

void signalHandler(int sig) {
    std::cout << "\n[INFO] Received signal " << sig << ", shutting down..." << std::endl;
    g_running = false;
}

class ProcessMonitorService {
private:
    ProcessManager process_manager_;
    std::unique_ptr<BpfManager> bpf_manager_;
    std::string output_file_;
    int export_interval_;
    
public:
    ProcessMonitorService(const std::string& output_file, int export_interval)
        : output_file_(output_file), export_interval_(export_interval) {}
    
    bool start() {
        // Начальное сканирование /proc
        ProcParser::scanAllProcesses(process_manager_);
        
        // Инициализация eBPF
        bpf_manager_ = std::make_unique<BpfManager>(process_manager_);
        if (!bpf_manager_->init()) {
            std::cerr << "[ERROR] Failed to initialize eBPF" << std::endl;
            return false;
        }
        
        // Запускаем поток экспорта данных
        std::thread export_thread([this]() {
            while (g_running) {
                std::this_thread::sleep_for(std::chrono::seconds(export_interval_));
                exportData();
            }
        });
        export_thread.detach();
        
        // Запускаем поток статистики
        std::thread stats_thread([this]() {
            while (g_running) {
                std::this_thread::sleep_for(std::chrono::seconds(60));
                printStats();
            }
        });
        stats_thread.detach();
        
        // Запускаем eBPF event loop (блокирующий вызов)
        bpf_manager_->start();
        
        return true;
    }
    
    void stop() {
        if (bpf_manager_) {
            bpf_manager_->stop();
        }
        exportData();  // Финальный экспорт
    }
    
    void exportData() {
        std::ofstream out(output_file_);
        if (out.is_open()) {
            out << process_manager_.toJson();
            out.close();
            std::cout << "[INFO] Data exported to " << output_file_ << std::endl;
        }
    }
    
    void printStats() {
        std::cout << "[STATS] Total processes tracked: " << process_manager_.getTotalCount()
                  << ", Alive: " << process_manager_.getAliveCount() << std::endl;
    }
};

// ============================================================================
// main()
// ============================================================================

void printUsage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "Options:\n"
              << "  -o <file>     Output JSON file (default: /var/run/process_monitor.json)\n"
              << "  -i <seconds>  Export interval (default: 10)\n"
              << "  -h            Show this help\n"
              << "\nRequires root privileges for eBPF.\n";
}

int main(int argc, char* argv[]) {
    std::string output_file = "/var/run/process_monitor.json";
    int export_interval = 10;
    
    // Парсинг аргументов
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "-o" && i + 1 < argc) {
            output_file = argv[++i];
        } else if (arg == "-i" && i + 1 < argc) {
            export_interval = std::stoi(argv[++i]);
        } else if (arg == "-h") {
            printUsage(argv[0]);
            return 0;
        }
    }
    
    // Проверка root
    if (getuid() != 0) {
        std::cerr << "[ERROR] This program must be run as root for eBPF access" << std::endl;
        return 1;
    }
    
    std::cout << "==================================" << std::endl;
    std::cout << "  Process Monitor Service v1.0" << std::endl;
    std::cout << "  Using eBPF for real-time tracking" << std::endl;
    std::cout << "==================================" << std::endl;
    std::cout << "[INFO] Output file: " << output_file << std::endl;
    std::cout << "[INFO] Export interval: " << export_interval << "s" << std::endl;
    
    // Установка обработчиков сигналов
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    
    // Создаём и запускаем сервис
    ProcessMonitorService service(output_file, export_interval);
    
    if (!service.start()) {
        return 1;
    }
    
    service.stop();
    
    std::cout << "[INFO] Service stopped" << std::endl;
    return 0;
}
