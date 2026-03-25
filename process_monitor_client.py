#!/usr/bin/env python3
"""
Python клиент для Process Monitor Service

Позволяет взаимодействовать с данными о процессах,
полученными от process-monitor сервиса.
"""

import json
import os
import time
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class ProcessInfo:
    """Информация о процессе"""
    pid: int
    ppid: int
    name: str
    cmdline: str
    is_alive: bool
    children: List[int] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            'pid': self.pid,
            'ppid': self.ppid,
            'name': self.name,
            'cmdline': self.cmdline,
            'is_alive': self.is_alive,
            'children': self.children
        }


class ProcessMonitorClient:
    """
    Клиент для работы с данными Process Monitor Service.
    
    Предоставляет удобный API для:
    - Получения информации о процессах
    - Построения деревьев процессов
    - Поиска процессов по различным критериям
    - Мониторинга изменений
    """
    
    def __init__(self, json_file: str = '/var/lib/process-monitor/processes.json'):
        self.json_file = json_file
        self._cache: Dict[int, ProcessInfo] = {}
        self._cache_time: float = 0
        self._cache_ttl: float = 5.0  # секунд
    
    def _load_data(self, force: bool = False) -> Dict[int, ProcessInfo]:
        """Загрузка данных с кэшированием"""
        current_time = time.time()
        
        if force or not self._cache or (current_time - self._cache_time) > self._cache_ttl:
            try:
                with open(self.json_file, 'r') as f:
                    data = json.load(f)
                
                self._cache = {}
                for p in data.get('processes', []):
                    info = ProcessInfo(
                        pid=p['pid'],
                        ppid=p['ppid'],
                        name=p['name'],
                        cmdline=p.get('cmdline', ''),
                        is_alive=p.get('is_alive', True),
                        children=p.get('children', [])
                    )
                    self._cache[info.pid] = info
                
                self._cache_time = current_time
            except FileNotFoundError:
                raise FileNotFoundError(f"Файл данных не найден: {self.json_file}")
            except json.JSONDecodeError as e:
                raise ValueError(f"Ошибка парсинга JSON: {e}")
        
        return self._cache
    
    def get_all_processes(self, alive_only: bool = True) -> Dict[int, ProcessInfo]:
        """Получить все процессы"""
        processes = self._load_data()
        if alive_only:
            return {pid: p for pid, p in processes.items() if p.is_alive}
        return processes.copy()
    
    def get_process(self, pid: int) -> Optional[ProcessInfo]:
        """Получить информацию о конкретном процессе"""
        processes = self._load_data()
        return processes.get(pid)
    
    def get_children(self, pid: int, recursive: bool = False) -> List[ProcessInfo]:
        """
        Получить дочерние процессы
        
        Args:
            pid: PID родительского процесса
            recursive: Если True, возвращает всех потомков рекурсивно
        
        Returns:
            Список дочерних процессов
        """
        processes = self._load_data()
        result = []
        visited = set()
        
        def collect_children(p: int):
            if p not in processes:
                return
            for child_pid in processes[p].children:
                if child_pid in processes and child_pid not in visited:
                    visited.add(child_pid)
                    result.append(processes[child_pid])
                    if recursive:
                        collect_children(child_pid)
        
        collect_children(pid)
        return result
    
    def get_parent_chain(self, pid: int) -> List[ProcessInfo]:
        """
        Получить цепочку родительских процессов до корня
        
        Args:
            pid: PID процесса
        
        Returns:
            Список процессов от указанного до init (PID 1)
        """
        processes = self._load_data()
        result = []
        current = pid
        visited = set()
        
        while current and current not in visited:
            visited.add(current)
            if current in processes:
                result.append(processes[current])
                current = processes[current].ppid
            else:
                break
        
        return result
    
    def get_process_tree(self, pid: int, max_depth: int = -1) -> dict:
        """
        Построить дерево процессов
        
        Args:
            pid: PID корневого процесса
            max_depth: Максимальная глубина (-1 = без ограничений)
        
        Returns:
            Дерево процессов в виде словаря
        """
        processes = self._load_data()
        
        def build_tree(p: int, depth: int) -> Optional[dict]:
            if p not in processes or (max_depth >= 0 and depth > max_depth):
                return None
            
            proc = processes[p]
            children_trees = []
            
            for child_pid in proc.children:
                child_tree = build_tree(child_pid, depth + 1)
                if child_tree:
                    children_trees.append(child_tree)
            
            return {
                'pid': proc.pid,
                'ppid': proc.ppid,
                'name': proc.name,
                'cmdline': proc.cmdline,
                'is_alive': proc.is_alive,
                'children': children_trees
            }
        
        return build_tree(pid, 0)
    
    def find_by_name(self, name: str, exact: bool = False) -> List[ProcessInfo]:
        """
        Найти процессы по имени
        
        Args:
            name: Имя процесса или паттерн
            exact: Если True, точное совпадение; иначе - подстрока
        
        Returns:
            Список подходящих процессов
        """
        processes = self._load_data()
        result = []
        
        for proc in processes.values():
            if exact:
                if proc.name == name:
                    result.append(proc)
            else:
                if name.lower() in proc.name.lower():
                    result.append(proc)
        
        return result
    
    def find_by_cmdline(self, pattern: str) -> List[ProcessInfo]:
        """
        Найти процессы по командной строке
        
        Args:
            pattern: Паттерн для поиска в cmdline
        
        Returns:
            Список подходящих процессов
        """
        processes = self._load_data()
        result = []
        
        for proc in processes.values():
            if pattern.lower() in proc.cmdline.lower():
                result.append(proc)
        
        return result
    
    def get_statistics(self) -> dict:
        """Получить статистику по процессам"""
        processes = self._load_data()
        
        total = len(processes)
        alive = sum(1 for p in processes.values() if p.is_alive)
        
        # Топ процессов по количеству детей
        top_parents = sorted(
            [(p.pid, p.name, len(p.children)) for p in processes.values()],
            key=lambda x: x[2],
            reverse=True
        )[:10]
        
        # Распределение по именам
        name_counts: Dict[str, int] = {}
        for proc in processes.values():
            name_counts[proc.name] = name_counts.get(proc.name, 0) + 1
        
        top_names = sorted(name_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return {
            'total_processes': total,
            'alive_processes': alive,
            'dead_processes': total - alive,
            'top_parents': top_parents,
            'top_process_names': top_names
        }
    
    def print_tree(self, pid: int = 1, max_depth: int = -1):
        """
        Вывести дерево процессов в консоль
        
        Args:
            pid: PID корневого процесса
            max_depth: Максимальная глубина
        """
        tree = self.get_process_tree(pid, max_depth)
        if not tree:
            print(f"Процесс {pid} не найден")
            return
        
        def print_node(node: dict, prefix: str = "", is_last: bool = True):
            connector = "└── " if is_last else "├── "
            status = "" if node['is_alive'] else " [DEAD]"
            print(f"{prefix}{connector}{node['pid']} {node['name']}{status}")
            
            children = node.get('children', [])
            for i, child in enumerate(children):
                is_last_child = (i == len(children) - 1)
                new_prefix = prefix + ("    " if is_last else "│   ")
                print_node(child, new_prefix, is_last_child)
        
        print(f"{tree['pid']} {tree['name']}")
        for i, child in enumerate(tree.get('children', [])):
            is_last = (i == len(tree.get('children', [])) - 1)
            print_node(child, "", is_last)


def main():
    """Пример использования"""
    client = ProcessMonitorClient()
    
    print("=" * 60)
    print(" Process Monitor Client Demo")
    print("=" * 60)
    
    # Статистика
    print("\n📊 Статистика:")
    stats = client.get_statistics()
    print(f"  Всего процессов: {stats['total_processes']}")
    print(f"  Живых: {stats['alive_processes']}")
    print(f"  Мёртвых: {stats['dead_processes']}")
    
    print("\n📈 Топ процессов по количеству детей:")
    for pid, name, count in stats['top_parents'][:5]:
        print(f"  {pid:6d} {name:20s} → {count} детей")
    
    # Поиск
    print("\n🔍 Поиск процессов 'python':")
    found = client.find_by_name('python')
    for proc in found[:5]:
        print(f"  PID {proc.pid}: {proc.cmdline[:50]}...")
    
    # Дерево процессов
    print("\n🌲 Дерево процессов (PID 1, глубина 2):")
    client.print_tree(pid=1, max_depth=2)
    
    # Цепочка родителей
    if found:
        print(f"\n⬆️ Цепочка родителей для PID {found[0].pid}:")
        chain = client.get_parent_chain(found[0].pid)
        for proc in chain:
            print(f"  {proc.pid}: {proc.name}")


if __name__ == '__main__':
    main()
