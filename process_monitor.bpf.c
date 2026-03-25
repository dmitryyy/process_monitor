/**
 * eBPF программа для мониторинга процессов
 * 
 * Отслеживает три события:
 * 1. fork    - создание нового процесса
 * 2. execve  - выполнение новой программы
 * 3. exit    - завершение процесса
 * 
 * События отправляются в userspace через ring buffer.
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Максимальная длина имени файла
#define FILENAME_MAX 256

// Структура события
struct event_t {
    int event_type;  // 0=fork, 1=exec, 2=exit
    __u32 pid;       // PID процесса
    __u32 ppid;      // PID родителя (только для fork)
    char comm[16];   // Имя команды
    char filename[FILENAME_MAX];  // Имя файла (для exec)
};

// Ring buffer для отправки событий в userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);  // 16 MB
} events SEC(".maps");

/*
 * Обработчик fork - отслеживаем создание новых процессов
 * 
 * Tracepoint: sched/sched_process_fork
 * Срабатывает при каждом вызове fork(), clone(), vfork()
 */
SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    struct event_t *event;
    
    // Резервируем место в ring buffer
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        // Ring buffer переполнен, пропускаем событие
        return 0;
    }
    
    // Заполняем данные о событии
    event->event_type = 0;  // fork
    event->pid = ctx->child_pid;
    event->ppid = ctx->parent_pid;
    
    // Копируем имя процесса-потомка
    bpf_probe_read_kernel_str(event->comm, sizeof(event->comm), ctx->child_comm);
    event->filename[0] = '\0';
    
    // Отправляем событие
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

/*
 * Обработчик execve - отслеживаем запуск программ
 * 
 * Tracepoint: syscalls/sys_enter_execve
 * Срабатывает при каждом вызове execve()
 */
SEC("tracepoint/syscalls/sys_enter_execve")
int tp_exec(struct trace_event_raw_sys_enter *ctx)
{
    struct event_t *event;
    const char *filename;
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    event->event_type = 1;  // exec
    
    // Получаем PID из контекста задачи
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = 0;  // Будет заполнено в userspace при необходимости
    
    // Получаем имя текущей команды
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    
    // Получаем имя файла для выполнения
    // ctx->args[0] содержит первый аргумент execve - путь к файлу
    filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(event->filename, sizeof(event->filename), filename);
    
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

/*
 * Обработчик exit - отслеживаем завершение процессов
 * 
 * Tracepoint: sched/sched_process_exit
 * Срабатывает при завершении процесса
 */
SEC("tracepoint/sched/sched_process_exit")
int tp_exit(struct trace_event_raw_sched_process_exit *ctx)
{
    struct event_t *event;
    
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    event->event_type = 2;  // exit
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = 0;
    
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    event->filename[0] = '\0';
    
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

// Лицензия (требуется для eBPF)
char LICENSE[] SEC("license") = "GPL";
