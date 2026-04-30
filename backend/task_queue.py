"""
Smart Risk Guardian - 智能风控卫士
异步任务队列模块
"""
import asyncio
import logging
from typing import Callable, Dict, Any, Optional, List
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum
import uuid

logger = logging.getLogger(__name__)


class TaskPriority(str, Enum):
    """任务优先级"""
    CRITICAL = "critical"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


class TaskStatus(str, Enum):
    """任务状态"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Task:
    """任务数据结构"""
    id: str
    name: str
    func: Callable
    args: tuple = field(default_factory=tuple)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    priority: TaskPriority = TaskPriority.NORMAL
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Any = None
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __lt__(self, other):
        """优先级比较"""
        order = {
            TaskPriority.CRITICAL: 0,
            TaskPriority.HIGH: 1,
            TaskPriority.NORMAL: 2,
            TaskPriority.LOW: 3
        }
        return order[self.priority] < order[other.priority]


class TaskQueue:
    """异步任务队列"""
    
    def __init__(self, max_workers: int = 5, max_queue_size: int = 1000):
        self.max_workers = max_workers
        self.max_queue_size = max_queue_size
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=max_queue_size)
        self._tasks: Dict[str, Task] = {}
        self._workers: List[asyncio.Task] = []
        self._running = False
        self._lock = asyncio.Lock()
        
    async def start(self):
        """启动任务队列"""
        if self._running:
            return
        
        self._running = True
        for i in range(self.max_workers):
            worker = asyncio.create_task(self._worker(i))
            self._workers.append(worker)
        logger.info(f"Task queue started with {self.max_workers} workers")
    
    async def stop(self):
        """停止任务队列"""
        self._running = False
        
        # 取消所有工作线程
        for worker in self._workers:
            worker.cancel()
        
        # 等待所有工作线程结束
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        logger.info("Task queue stopped")
    
    async def _worker(self, worker_id: int):
        """工作线程"""
        logger.info(f"Worker {worker_id} started")
        
        while self._running:
            try:
                # 从队列获取任务
                priority, task_id = await asyncio.wait_for(
                    self._queue.get(),
                    timeout=1.0
                )
                
                task = self._tasks.get(task_id)
                if not task:
                    continue
                
                # 执行任务
                task.status = TaskStatus.RUNNING
                task.started_at = datetime.now()
                logger.info(f"Worker {worker_id} executing task {task.name} ({task_id})")
                
                try:
                    if asyncio.iscoroutinefunction(task.func):
                        task.result = await task.func(*task.args, **task.kwargs)
                    else:
                        task.result = task.func(*task.args, **task.kwargs)
                    
                    task.status = TaskStatus.COMPLETED
                    task.completed_at = datetime.now()
                    logger.info(f"Task {task.name} completed successfully")
                    
                except Exception as e:
                    task.status = TaskStatus.FAILED
                    task.error = str(e)
                    task.completed_at = datetime.now()
                    logger.error(f"Task {task.name} failed: {e}")
                
                finally:
                    self._queue.task_done()
                    
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Worker {worker_id} error: {e}")
        
        logger.info(f"Worker {worker_id} stopped")
    
    async def submit(
        self,
        name: str,
        func: Callable,
        *args,
        priority: TaskPriority = TaskPriority.NORMAL,
        task_id: Optional[str] = None,
        **kwargs
    ) -> str:
        """
        提交任务
        
        Args:
            name: 任务名称
            func: 任务函数
            *args: 位置参数
            priority: 优先级
            task_id: 任务ID，不指定则自动生成
            **kwargs: 关键字参数
            
        Returns:
            任务ID
        """
        if task_id is None:
            task_id = str(uuid.uuid4())
        
        task = Task(
            id=task_id,
            name=name,
            func=func,
            args=args,
            kwargs=kwargs,
            priority=priority
        )
        
        async with self._lock:
            self._tasks[task_id] = task
        
        # 根据优先级设置队列权重
        priority_weight = {
            TaskPriority.CRITICAL: 0,
            TaskPriority.HIGH: 1,
            TaskPriority.NORMAL: 2,
            TaskPriority.LOW: 3
        }
        
        await self._queue.put((priority_weight[priority], task_id))
        logger.info(f"Task {name} submitted with priority {priority.value}")
        
        return task_id
    
    async def get_task(self, task_id: str) -> Optional[Task]:
        """获取任务状态"""
        async with self._lock:
            return self._tasks.get(task_id)
    
    async def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        async with self._lock:
            task = self._tasks.get(task_id)
            if task and task.status == TaskStatus.PENDING:
                task.status = TaskStatus.CANCELLED
                return True
        return False
    
    def get_queue_size(self) -> int:
        """获取队列大小"""
        return self._queue.qsize()
    
    def get_active_count(self) -> int:
        """获取活跃任务数"""
        return sum(1 for t in self._tasks.values() if t.status == TaskStatus.RUNNING)
    
    def get_pending_count(self) -> int:
        """获取待处理任务数"""
        return sum(1 for t in self._tasks.values() if t.status == TaskStatus.PENDING)


class TaskQueueManager:
    """任务队列管理器（单例）"""
    
    _instance = None
    _queue: Optional[TaskQueue] = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    async def get_queue(self) -> TaskQueue:
        """获取任务队列实例"""
        if self._queue is None:
            self._queue = TaskQueue(max_workers=5, max_queue_size=1000)
            await self._queue.start()
        return self._queue
    
    async def shutdown(self):
        """关闭任务队列"""
        if self._queue:
            await self._queue.stop()
            self._queue = None


# 全局任务队列管理器实例
task_queue_manager = TaskQueueManager()


async def get_task_queue() -> TaskQueue:
    """获取全局任务队列"""
    return await task_queue_manager.get_queue()


async def submit_task(
    name: str,
    func: Callable,
    *args,
    priority: TaskPriority = TaskPriority.NORMAL,
    **kwargs
) -> str:
    """提交任务的快捷函数"""
    queue = await get_task_queue()
    return await queue.submit(name, func, *args, priority=priority, **kwargs)
