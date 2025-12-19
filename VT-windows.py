import customtkinter as ctk
import tkinter as tk
from PIL import Image, ImageDraw
import pystray
import threading
import keyboard
import os
import webbrowser
import sys
import json
import time
import asyncio
import websockets
import subprocess
import warnings
import ctypes # 🟢 برای مخفی کردن از تسک‌بار
import psutil
import uuid
import hashlib
import signal
import atexit
import logging
from datetime import datetime
import re

warnings.filterwarnings("ignore")

def get_mouse_position():
    """گرفتن موقعیت ماوس با ctypes (بدون نیاز به کتابخانه خارجی)"""
    try:
        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]
        
        pt = POINT()
        ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
        return pt.x, pt.y
    except:
        # اگر ctypes کار نکرد، موقعیت پیش‌فرض برگردان
        return 100, 100

# --- تنظیمات ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

CONFIG_FILE = "vt_config.json"
ENGINE_FILENAME = "engine.html"
ENGINE_TITLE = "VT_HIDDEN_ENGINE_V3" # باید دقیقاً با تایتل HTML یکی باشد
PROFILE_DIR_NAME = "vt_profile"
WS_PORT = 8765
API_URL = "http://localhost:3000/api/stt"

# --- تنظیمات لاگ ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('vocaltype_processes.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
process_logger = logging.getLogger('ProcessManager')

# --- استایل‌ها ---
FONT_HEADER = ("Segoe UI", 40, "bold")
FONT_TITLE = ("Segoe UI", 18, "bold")
FONT_TEXT = ("Segoe UI", 12)
FONT_SMALL = ("Segoe UI", 10)

# --- توابع امنیتی ---
def validate_text_input(text, max_length=1000):
    """اعتبارسنجی ورودی‌های متنی برای جلوگیری از تزریق کد"""
    if not isinstance(text, str):
        return False
    
    # محدود کردن طول
    if len(text) > max_length:
        return False
    
    # حذف کاراکترهای خطرناک
    dangerous_chars = ['<', '>', '&', '"', "'", '|', ';', '`', '$', '(', ')', '{', '}']
    for char in dangerous_chars:
        if char in text:
            return False
    
    return True

def sanitize_filename(filename):
    """پاکسازی نام فایل از کاراکترهای خطرناک"""
    if not isinstance(filename, str):
        return None
    
    # حذف کاراکترهای غیرمجاز در نام فایل
    illegal_chars = r'[<>:"/\\|?*]'
    clean_name = re.sub(illegal_chars, '_', filename)
    
    # محدود کردن طول
    if len(clean_name) > 255:
        clean_name = clean_name[:255]
    
    return clean_name

def safe_keyboard_write(text):
    """نوشتن امن با کیبورد پس از اعتبارسنجی"""
    if validate_text_input(text):
        try:
            keyboard.write(text)
            return True
        except Exception as e:
            process_logger.error(f"Keyboard write error: {e}")
    return False

def safe_file_operation(file_path, mode='r', content=None):
    """عملیات امن با فایل‌ها"""
    try:
        # اعتبارسنجی مسیر فایل
        abs_path = os.path.abspath(file_path)
        
        # جلوگیری از Path Traversal
        if '..' in abs_path or abs_path.startswith('\\\\'):
            raise SecurityError("Invalid file path")
        
        # اعتبارسنجی دایرکتوری
        allowed_dirs = [os.path.abspath('.'), os.path.abspath(os.path.dirname(__file__))]
        if not any(abs_path.startswith(allowed_dir) for allowed_dir in allowed_dirs):
            raise SecurityError("File path outside allowed directories")
        
        if mode in ['r', 'rb']:
            with open(abs_path, mode, encoding='utf-8' if mode == 'r' else None) as f:
                return f.read()
        elif mode in ['w', 'wb']:
            if content is not None:
                with open(abs_path, mode, encoding='utf-8' if mode == 'w' else None) as f:
                    f.write(content)
                return True
            else:
                raise ValueError("Content required for write operations")
        else:
            raise ValueError(f"Unsupported file mode: {mode}")
            
    except Exception as e:
        process_logger.error(f"Safe file operation error: {e}")
        return None

class SecurityError(Exception):
    """خطای امنیتی سفارشی"""
    pass

# --- سیستم مدیریت پروسه‌های پیشرفته ---
class ProcessManager:
    """سیستم مدیریت هوشمند پروسه‌های VocalType"""
    
    _instance = None
    _initialized = False
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not self._initialized:
            self.process_id = f"VT_{uuid.uuid4().hex[:8]}"
            self.session_id = hashlib.md5(f"{datetime.now()}_{os.getpid()}".encode()).hexdigest()[:12]
            self.managed_processes = {}
            self.process_whitelist = set()
            self.watchdog_active = False
            self.cleanup_timer = None
            self._lock = threading.RLock()
            
            # تنظیم لاگ‌گیر
            self.logger = logging.getLogger(f'ProcessManager_{self.process_id}')
            
            # ثبت تمیزکننده در خروج
            atexit.register(self.cleanup_all_processes)
            
            # بازیابی پروسه‌های سرگردان
            self.recover_orphaned_processes()
            
            self._initialized = True
            process_logger.info(f"ProcessManager initialized with ID: {self.process_id}")
    
    def generate_process_signature(self, process):
        """تولید امضای منحصربه‌فرد برای پروسه"""
        try:
            create_time = datetime.fromtimestamp(process.create_time()).strftime("%Y%m%d_%H%M%S")
            cmd_line = " ".join(process.cmdline()) if process.cmdline() else ""
            signature = f"{process.pid}_{process.name()}_{create_time}_{hashlib.md5(cmd_line.encode()).hexdigest()[:8]}"
            return signature
        except Exception as e:
            self.logger.warning(f"Error generating signature for process {process.pid}: {e}")
            return f"{process.pid}_{process.name()}_unknown"
    
    def is_vocaltype_process(self, process):
        """تشخیص اینکه آیا پروسه متعلق به VocalType است"""
        try:
            # بررسی از طریق خط فرمان
            cmdline = " ".join(process.cmdline()).lower()
            
            # معیارهای شناسایی پروسه‌های VocalType
            vt_indicators = [
                "--app=file:///",
                ENGINE_FILENAME.lower(),
                PROFILE_DIR_NAME.lower(),
                f"--user-data-dir={PROFILE_DIR_NAME}".lower(),
                "vt_hidden_engine",
                "vocaltype"
            ]
            
            # بررسی وجود نشانه‌ها
            vt_found = any(indicator in cmdline for indicator in vt_indicators)
            
            # بررسی از طریق متغیرهای محیطی
            try:
                if hasattr(process, 'environ'):
                    env_vars = str(process.environ()).lower()
                    vt_found = vt_found or any("vocaltype" in env_vars or "vt_" in env_vars for indicator in vt_indicators)
            except:
                pass
            
            return vt_found
            
        except Exception as e:
            self.logger.warning(f"Error checking process {process.pid}: {e}")
            return False
    
    def scan_existing_processes(self):
        """اسکن پروسه‌های موجود و شناسایی پروسه‌های VocalType"""
        vocaltype_processes = []
        
        try:
            for process in psutil.process_iter(['pid', 'name', 'cmdline', 'create_time']):
                try:
                    if self.is_vocaltype_process(process):
                        signature = self.generate_process_signature(process)
                        vocaltype_processes.append({
                            'process': process,
                            'signature': signature,
                            'pid': process.pid
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            self.logger.error(f"Error scanning processes: {e}")
            
        return vocaltype_processes
    
    def recover_orphaned_processes(self):
        """بازیابی و مدیریت پروسه‌های سرگردان از اجراهای قبلی"""
        self.logger.info("Scanning for orphaned VocalType processes...")
        
        orphaned = self.scan_existing_processes()
        
        if orphaned:
            self.logger.warning(f"Found {len(orphaned)} orphaned VocalType processes")
            
            for proc_info in orphaned:
                proc = proc_info['process']
                signature = proc_info['signature']
                
                # افزودن به لیست مدیریت
                with self._lock:
                    self.managed_processes[signature] = {
                        'process': proc,
                        'pid': proc.pid,
                        'managed_time': datetime.now(),
                        'session_id': self.session_id,
                        'recovered': True
                    }
                
                self.logger.info(f"Recovered orphaned process: {signature} (PID: {proc.pid})")
                
                # تصمیم‌گیری برای ادامه یا خاتمه
                try:
                    # بررسی سن پروسه
                    age_seconds = time.time() - proc.create_time()
                    if age_seconds > 3600:  # بیشتر از 1 ساعت
                        self.logger.warning(f"Terminating old orphaned process: {signature} (age: {age_seconds:.0f}s)")
                        self.terminate_process(signature, force=True)
                    else:
                        self.logger.info(f"Keeping recent orphaned process: {signature} (age: {age_seconds:.0f}s)")
                        
                except Exception as e:
                    self.logger.error(f"Error handling orphaned process {signature}: {e}")
    
    def register_process(self, process, metadata=None):
        """ثبت یک پروسه جدید در سیستم مدیریت"""
        if not process:
            return False
            
        try:
            signature = self.generate_process_signature(process)
            
            with self._lock:
                self.managed_processes[signature] = {
                    'process': process,
                    'pid': process.pid,
                    'registered_time': datetime.now(),
                    'session_id': self.session_id,
                    'metadata': metadata or {},
                    'recovered': False
                }
                
                # افزودن به لیست سفید
                self.process_whitelist.add(signature)
            
            self.logger.info(f"Registered process: {signature} (PID: {process.pid})")
            return True
            
        except Exception as e:
            self.logger.error(f"Error registering process: {e}")
            return False
    
    def terminate_process(self, signature, force=False, timeout=10):
        """خاتمه دادن به یک پروسه مشخص با روش امن"""
        with self._lock:
            if signature not in self.managed_processes:
                self.logger.warning(f"Process {signature} not found in managed processes")
                return False
            
            proc_info = self.managed_processes[signature]
            pid = proc_info['pid']
            
        try:
            process = psutil.Process(pid)
            
            if not process.is_running():
                self.logger.info(f"Process {signature} already terminated")
                with self._lock:
                    self.managed_processes.pop(signature, None)
                    self.process_whitelist.discard(signature)
                return True
            
            self.logger.info(f"Terminating process {signature} (PID: {pid}, force={force})")
            
            if force:
                # خاتمه اجباری
                process.kill()
            else:
                # خاتمه تدریجی
                process.terminate()
                
                # انتظار برای خاتمه کامل
                try:
                    process.wait(timeout=timeout)
                except psutil.TimeoutExpired:
                    self.logger.warning(f"Process {signature} didn't terminate gracefully, using force")
                    process.kill()
                    process.wait(timeout=5)
            
            # پاکسازی از لیست‌ها
            with self._lock:
                self.managed_processes.pop(signature, None)
                self.process_whitelist.discard(signature)
            
            self.logger.info(f"Successfully terminated process {signature}")
            return True
            
        except psutil.NoSuchProcess:
            self.logger.info(f"Process {signature} already terminated")
            with self._lock:
                self.managed_processes.pop(signature, None)
                self.process_whitelist.discard(signature)
            return True
            
        except Exception as e:
            self.logger.error(f"Error terminating process {signature}: {e}")
            return False
    
    def start_watchdog(self):
        """راه‌اندازی سرویس نظارت بر پروسه‌ها"""
        if self.watchdog_active:
            return
            
        self.watchdog_active = True
        
        def watchdog_loop():
            while self.watchdog_active:
                try:
                    self.monitor_processes()
                    time.sleep(5)  # بررسی هر 5 ثانیه
                except Exception as e:
                    self.logger.error(f"Watchdog error: {e}")
                    time.sleep(10)
        
        watchdog_thread = threading.Thread(target=watchdog_loop, daemon=True)
        watchdog_thread.start()
        self.logger.info("Process watchdog started")
    
    def stop_watchdog(self):
        """متوقف کردن سرویس نظارت"""
        self.watchdog_active = False
        self.logger.info("Process watchdog stopped")
    
    def monitor_processes(self):
        """نظارت بر وضعیت پروسه‌های مدیریت شده (بهینه شده)"""
        # جمع‌آوری PIDها برای کاهش قفل‌ها
        with self._lock:
            processes_to_check = [(sig, info['pid']) for sig, info in self.managed_processes.items()]
        
        # بررسی دسته‌ای برای کاهش فراخوانی‌های سیستمی
        pids_to_check = [pid for _, pid in processes_to_check]
        running_processes = {p.pid: p for p in psutil.process_iter(['pid']) if p.pid in pids_to_check}
        
        for signature, pid in processes_to_check:
            try:
                if pid not in running_processes:
                    # پروسه وجود ندارد
                    with self._lock:
                        self.managed_processes.pop(signature, None)
                        self.process_whitelist.discard(signature)
                    self.logger.info(f"Process {signature} stopped automatically")
                    continue
                
                process = running_processes[pid]
                
                # بررسی مصرف منابع با فرکانس کمتر (هر 3 چک یک بار)
                if hash(signature) % 3 == int(time.time()) % 3:
                    memory_mb = process.memory_info().rss / 1024 / 1024
                    
                    if memory_mb > 300:  # کاهش آستانه حافظه
                        self.logger.warning(f"High memory usage - {signature}: {memory_mb:.1f}MB")
                        
            except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
                with self._lock:
                    self.managed_processes.pop(signature, None)
                    self.process_whitelist.discard(signature)
                self.logger.warning(f"Process {signature} access error: {e}")
            except Exception as e:
                self.logger.error(f"Error monitoring process {signature}: {e}")
    
    def cleanup_all_processes(self):
        """تمیز کردن تمام پروسه‌های مدیریت شده در خروج"""
        self.logger.info("Starting cleanup of all managed processes...")
        
        with self._lock:
            signatures = list(self.managed_processes.keys())
        
        # توقف نظارت
        self.stop_watchdog()
        
        # تایمر امن برای انتظار
        if self.cleanup_timer:
            self.cleanup_timer.cancel()
        
        # خاتمه تمام پروسه‌ها
        for signature in signatures:
            self.terminate_process(signature, force=False, timeout=5)
        
        # بررسی مجدد برای پروسه‌های مقاوم
        time.sleep(2)
        remaining = self.scan_existing_processes()
        
        for proc_info in remaining:
            try:
                signature = proc_info['signature']
                self.logger.warning(f"Force terminating remaining process: {signature}")
                proc_info['process'].kill()
            except Exception as e:
                self.logger.error(f"Error in final cleanup: {e}")
        
        self.logger.info("Process cleanup completed")
    
    def get_process_status(self):
        """دریافت وضعیت فعلی پروسه‌ها"""
        with self._lock:
            status = {
                'process_id': self.process_id,
                'session_id': self.session_id,
                'managed_processes': len(self.managed_processes),
                'whitelisted': len(self.process_whitelist),
                'watchdog_active': self.watchdog_active,
                'processes': []
            }
            
            for signature, proc_info in self.managed_processes.items():
                try:
                    process = psutil.Process(proc_info['pid'])
                    status['processes'].append({
                        'signature': signature,
                        'pid': proc_info['pid'],
                        'status': 'running' if process.is_running() else 'stopped',
                        'cpu_percent': process.cpu_percent(),
                        'memory_mb': process.memory_info().rss / 1024 / 1024,
                        'recovered': proc_info.get('recovered', False)
                    })
                except:
                    status['processes'].append({
                        'signature': signature,
                        'pid': proc_info['pid'],
                        'status': 'error',
                        'recovered': proc_info.get('recovered', False)
                    })
        
        return status
    
    def stress_test_cycles(self, cycles=5):
        """تست استرس با چرخه‌های متعدد باز و بسته شدن"""
        self.logger.info(f"Starting stress test with {cycles} cycles")
        
        for i in range(cycles):
            try:
                self.logger.info(f"Stress test cycle {i+1}/{cycles}")
                
                # شبیه‌سازی راه‌اندازی (فقط در محیط تست)
                allowed_executables = ['notepad.exe']
                if allowed_executables[0] in allowed_executables:
                    test_proc = subprocess.Popen(
                        [allowed_executables[0]], 
                        stdout=subprocess.DEVNULL, 
                        stderr=subprocess.DEVNULL,
                        creationflags=0x08000000  # CREATE_NO_WINDOW
                    )
                test_psutil = psutil.Process(test_proc.pid)
                
                # ثبت در سیستم
                self.register_process(test_psutil, {'test_cycle': i+1})
                
                # انتظار کوتاه
                time.sleep(2)
                
                # خاتمه
                self.terminate_process(self.generate_process_signature(test_psutil))
                
                # انتظار بین چرخه‌ها
                time.sleep(1)
                
            except Exception as e:
                self.logger.error(f"Stress test cycle {i+1} failed: {e}")
        
        self.logger.info("Stress test completed")

# ایجاد نمونه گلوبال از ProcessManager
process_manager = ProcessManager()

def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

# 🟢 کلاس جدید برای مدیریت پنجره‌های ویندوز
class WindowHider:
    """کلاسی برای مخفی کردن پنجره‌ها از تسک‌بار"""
    
    GWL_EXSTYLE = -20
    WS_EX_TOOLWINDOW = 0x00000080
    WS_EX_APPWINDOW = 0x00040000

    @staticmethod
    def hide_from_taskbar(window_title):
        try:
            # پیدا کردن هندل پنجره (HWND)
            hwnd = ctypes.windll.user32.FindWindowW(None, window_title)
            if hwnd:
                # تغییر استایل پنجره به ToolWindow (که در تسک‌بار نشان داده نمی‌شود)
                style = ctypes.windll.user32.GetWindowLongW(hwnd, WindowHider.GWL_EXSTYLE)
                style = (style & ~WindowHider.WS_EX_APPWINDOW) | WindowHider.WS_EX_TOOLWINDOW
                ctypes.windll.user32.SetWindowLongW(hwnd, WindowHider.GWL_EXSTYLE, style)
                # رفرش کردن پنجره برای اعمال تغییرات (مخفی و آشکار کردن)
                ctypes.windll.user32.ShowWindow(hwnd, 0) # Hide
                ctypes.windll.user32.ShowWindow(hwnd, 5) # Show (but as toolwindow)
                # فرستادن به ناکجا آباد
                ctypes.windll.user32.SetWindowPos(hwnd, 0, -32000, -32000, 0, 0, 0x0001 | 0x0004)
                return True
        except Exception as e:
            print(f"Hiding Error: {e}")
        return False

class BrowserManager:
    _process = None
    _engine_running = False
    _engine_lock = threading.Lock()
    _start_time = 0

    @staticmethod
    def get_chrome_path():
        paths = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
        ]
        for path in paths:
            if os.path.exists(path): return path
        return None

    @staticmethod
    def is_engine_running():
        """بررسی اینکه آیا انجین در حال اجرا هست یا نه"""
        with BrowserManager._engine_lock:
            if BrowserManager._process and BrowserManager._process.poll() is None:
                return True
            return BrowserManager._engine_running and BrowserManager.check_existing_engine()

    @staticmethod
    def check_existing_engine():
        """بررسی وجود انجین در حال اجرا از طریق socket و WebSocket"""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex(('localhost', WS_PORT))
            sock.close()
            return result == 0
        except:
            return False

    @staticmethod
    def get_engine_status_file():
        """مسیر فایل وضعیت انجین"""
        base_path = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath(".")
        return os.path.join(base_path, ".vt_engine_status")

    @staticmethod
    def save_engine_status(running=True):
        """ذخیره وضعیت انجین"""
        try:
            status_file = BrowserManager.get_engine_status_file()
            content = f"running={running}&timestamp={int(time.time())}"
            if not safe_file_operation(status_file, 'w', content):
                process_logger.error("Failed to save engine status")
        except Exception as e:
            process_logger.error(f"Engine status save error: {e}")

    @staticmethod
    def load_engine_status():
        """خواندن وضعیت ذخیره شده انجین"""
        try:
            status_file = BrowserManager.get_engine_status_file()
            if not os.path.exists(status_file):
                return False, 0
            
            content = safe_file_operation(status_file, 'r')
            if content and "running=true" in content.lower():
                parts = content.split('&')
                timestamp = 0
                for part in parts:
                    if part.startswith('timestamp='):
                        try:
                            timestamp = int(part.split('=')[1])
                        except (ValueError, IndexError):
                            pass
                return True, timestamp
        except Exception as e:
            process_logger.error(f"Engine status load error: {e}")
        return False, 0

    @staticmethod
    def is_engine_persistent():
        """بررسی اینکه آیا انجین باید به صورت دائمی اجرا شود"""
        running, timestamp = BrowserManager.load_engine_status()
        if not running:
            return False
        
        # اگر کمتر از 24 ساعت پیش اجرا شده، دائمی در نظر بگیر
        current_time = int(time.time())
        return (current_time - timestamp) < 86400  # 24 ساعت

    @staticmethod
    def kill_existing_engine():
        """کشتن پروسه‌های قبلی انجین برای جلوگیری از تداخل"""
        with BrowserManager._engine_lock:
            # استفاده از ProcessManager برای مدیریت هوشمند
            if BrowserManager._process:
                try:
                    # ثبت در ProcessManager قبل از خاتمه
                    process_psutil = psutil.Process(BrowserManager._process.pid)
                    signature = process_manager.generate_process_signature(process_psutil)
                    process_manager.terminate_process(signature, force=False, timeout=5)
                except:
                    try:
                        BrowserManager._process.kill()
                        BrowserManager._process.wait(timeout=5)
                    except:
                        pass
                BrowserManager._process = None
            BrowserManager._engine_running = False
            BrowserManager.save_engine_status(False)
            
            # اسکن و خاتمه پروسه‌های سرگردان VocalType
            orphaned = process_manager.scan_existing_processes()
            for proc_info in orphaned:
                try:
                    signature = proc_info['signature']
                    process_manager.terminate_process(signature, force=True)
                except Exception as e:
                    process_logger.error(f"Error killing orphaned process {signature}: {e}")

    @staticmethod
    def launch_engine(force_restart=False):
        """اجرای موتور صوتی - فقط در صورت عدم وجود یا با اجبار"""
        # بررسی اینکه آیا انجین از قبل در حال اجراست
        if not force_restart and BrowserManager.is_engine_running():
            print("Engine already running.")
            return True

        # اگر مجبور به راه‌اندازی مجدد هستیم، اول بکش
        if force_restart:
            BrowserManager.kill_existing_engine()

        chrome_path = BrowserManager.get_chrome_path()
        if not chrome_path: 
            print("Chrome/Edge not found.")
            return False

        file_path = resource_path(ENGINE_FILENAME)
        
        # اعتبارسنجی مسیر فایل برای جلوگیری از Path Traversal
        abs_file_path = os.path.abspath(file_path)
        if not abs_file_path.startswith(os.path.abspath('.')):
            process_logger.error("Invalid engine file path detected")
            return False
            
        engine_url = f"file:///{abs_file_path}"
        
        # اعتبارسنجی و ساخت دایرکتوری پروفایل امن
        base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath(".")
        profile_name = sanitize_filename(PROFILE_DIR_NAME)
        user_data_dir = os.path.join(base_dir, profile_name)
        
        # اطمینان از وجود دایرکتوری با مجوزهای امن
        try:
            os.makedirs(user_data_dir, exist_ok=True)
            # محدود کردن مجوزها فقط به کاربر فعلی
            os.chmod(user_data_dir, 0o700)
        except Exception as e:
            process_logger.error(f"Failed to create secure profile directory: {e}")
            return False
        
        # آیا اولین بار است؟ (پوشه وجود ندارد)
        is_first_run = not os.path.exists(user_data_dir)
        should_show_window = is_first_run or force_restart
        
        # اعتبارسنجی مسیر Chrome برای جلوگیری از اجرای فایل‌های مخرب
        abs_chrome_path = os.path.abspath(chrome_path)
        allowed_chrome_paths = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", 
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
        ]
        
        if abs_chrome_path not in [os.path.abspath(p) for p in allowed_chrome_paths]:
            process_logger.error(f"Unauthorized Chrome path: {abs_chrome_path}")
            return False

        args = [
            chrome_path,
            f"--app={engine_url}",
            f"--user-data-dir={user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--use-fake-ui-for-media-stream",
            "--disable-extensions",
            "--disable-plugins",
            "--disable-images",
            "--disable-javascript-harmony-shipping",
            "--disable-background-timer-throttling",
            "--disable-web-security",  # برای دسترسی به file://
            "--allow-running-insecure-content",
            "--disable-features=VizDisplayCompositor"
        ]

        if not should_show_window:
            # اجرای کاملا مخفی
            args.extend([
                "--window-position=-32000,-32000", 
                "--window-size=1,1",
                "--silent-launch"
            ])
        else:
            # نمایش برای گرفتن مجوز یا ریستارت
            args.extend([
                "--window-position=center", 
                "--window-size=450,550"
            ])

        try:
            with BrowserManager._engine_lock:
                creation_flags = 0x08000000 if not should_show_window else 0  # CREATE_NO_WINDOW
                BrowserManager._process = subprocess.Popen(
                    args, 
                    creationflags=creation_flags,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                BrowserManager._engine_running = True
                BrowserManager._start_time = time.time()
                BrowserManager.save_engine_status(True)
                
                # ثبت پروسه در ProcessManager
                try:
                    process_psutil = psutil.Process(BrowserManager._process.pid)
                    metadata = {
                        'engine_type': 'vocaltype',
                        'show_window': should_show_window,
                        'chrome_path': chrome_path,
                        'user_data_dir': user_data_dir,
                        'launch_time': datetime.now().isoformat()
                    }
                    process_manager.register_process(process_psutil, metadata)
                except Exception as e:
                    process_logger.error(f"Error registering process with ProcessManager: {e}")
            
            print(f"Engine launched successfully (show_window={should_show_window})")
            
            # تلاش برای مخفی کردن از تسک‌بار (چند بار تلاش چون لود شدن طول می‌کشد)
            if not should_show_window:
                threading.Thread(target=BrowserManager._hide_taskbar_loop, daemon=True).start()
                
            return True
        except Exception as e:
            print(f"Launch Error: {e}")
            with BrowserManager._engine_lock:
                BrowserManager._engine_running = False
                BrowserManager.save_engine_status(False)
            return False

    @staticmethod
    def _hide_taskbar_loop():
        # 20 بار در 10 ثانیه تلاش می‌کند پنجره را پیدا و از تسک‌بار حذف کند
        for i in range(20):
            time.sleep(0.5)
            if WindowHider.hide_from_taskbar(ENGINE_TITLE):
                print("Engine hidden from Taskbar successfully.")
                break
            if i % 4 == 3:  # هر 2 ثانیه یک بار چاپ کن
                print(f"Trying to hide engine window... ({i+1}/20)")

    @staticmethod
    def ensure_engine_persistence():
        """اطمینان از دائمی بودن انجین در طول اجرای نرم‌افزار"""
        def monitor_engine():
            while True:
                time.sleep(5)  # هر 5 ثانیه یک بار بررسی کن
                if not BrowserManager.is_engine_running():
                    print("Engine crashed, restarting...")
                    BrowserManager.launch_engine(force_restart=True)
        
        threading.Thread(target=monitor_engine, daemon=True).start()

class ConfigManager:
    @staticmethod
    def get_config_path():
        base_path = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath(".")
        return os.path.join(base_path, CONFIG_FILE)

    @staticmethod
    def load_config():
        path = ConfigManager.get_config_path()
        if os.path.exists(path):
            try:
                content = safe_file_operation(path, 'r')
                if content:
                    config = json.loads(content)
                    # اعتبارسنجی محتویات کانفیگ
                    if isinstance(config, dict) and 'hotkey' in config:
                        # اعتبارسنجی hotkey
                        hotkey = str(config['hotkey']).lower()
                        allowed_keys = ['f1', 'f2', 'f3', 'f4', 'f5', 'f6', 'f7', 'f8', 'f9', 'f10', 'f11', 'f12']
                        if hotkey in allowed_keys:
                            return config
            except (json.JSONDecodeError, ValueError, KeyError) as e:
                process_logger.error(f"Config load error: {e}")
        return {"hotkey": "f8"}

    @staticmethod
    def save_config(config):
        path = ConfigManager.get_config_path()
        try:
            # اعتبارسنجی قبل از ذخیره
            if isinstance(config, dict) and 'hotkey' in config:
                hotkey = str(config['hotkey']).lower()
                allowed_keys = ['f1', 'f2', 'f3', 'f4', 'f5', 'f6', 'f7', 'f8', 'f9', 'f10', 'f11', 'f12']
                if hotkey in allowed_keys:
                    content = json.dumps(config, indent=2)
                    return safe_file_operation(path, 'w', content)
            process_logger.error("Invalid config data rejected")
            return False
        except Exception as e:
            process_logger.error(f"Config save error: {e}")
            return False

class OverlayWindow(ctk.CTkToplevel):
    def __init__(self):
        super().__init__()
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.attributes("-alpha", 0.90)
        self.configure(fg_color="#0f172a") 
        
        self.frame = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=50, border_width=1, border_color="#334155")
        self.frame.pack(expand=True, fill="both", padx=2, pady=2)
        
        self.lbl_icon = ctk.CTkLabel(self.frame, text="●", text_color="#ef4444", font=("Arial", 28))
        self.lbl_icon.pack(side="right", padx=(5, 15))
        
        self.lbl_text = ctk.CTkLabel(self.frame, text="... گوش می‌کنم", text_color="white", font=FONT_TEXT)
        self.lbl_text.pack(side="right", padx=(15, 5))

        self.withdraw()

    def update_text(self, text):
        if len(text) > 25: text = "..." + text[-25:] 
        self.lbl_text.configure(text=text)

    def show_near_mouse(self):
        try:
            x, y = get_mouse_position()
            self.geometry(f"250x50+{x + 20}+{y + 20}")
            self.deiconify()
        except:
            pass

class MainWindow(ctk.CTk):
    def __init__(self, app_logic):
        super().__init__()
        self.app_logic = app_logic
        self.title("VT | دستیار هوشمند")
        self.geometry("400x550")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self.hide_window)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def hide_window(self):
        self.withdraw()
        
    def setup_ui(self):
        self.header_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.header_frame.pack(pady=(40, 20))
        ctk.CTkLabel(self.header_frame, text="VT", font=("Arial Black", 50), text_color="white").pack()
        ctk.CTkLabel(self.header_frame, text="Vocal Type Assistant", font=("Segoe UI", 12, "bold"), text_color="#64748b").pack()

        self.tabview = ctk.CTkTabview(self, width=360, height=350, corner_radius=15)
        self.tabview.pack(pady=10)
        self.tab_settings = self.tabview.add("تنظیمات")
        self.tab_guide = self.tabview.add("راهنما")
        self.tab_about = self.tabview.add("درباره")

        self.setup_settings_tab()
        self.setup_guide_tab()
        self.setup_about_tab()

    def setup_settings_tab(self):
        frame = self.tab_settings
        ctk.CTkLabel(frame, text=":کلید میانبر فعال", font=FONT_TITLE, anchor="e").pack(pady=(30, 10), padx=20, fill="x")
        
        self.btn_hotkey = ctk.CTkButton(
            frame, 
            text=self.app_logic.config["hotkey"].upper(),
            font=("Segoe UI", 20, "bold"),
            fg_color="#334155",
            hover_color="#475569",
            height=50,
            corner_radius=10,
            command=self.start_hotkey_listener
        )
        self.btn_hotkey.pack(pady=5, padx=40, fill="x")
        self.lbl_status = ctk.CTkLabel(frame, text="(برای تغییر کلیک کنید)", text_color="gray", font=FONT_SMALL)
        self.lbl_status.pack()
        
        # دکمه ریست
        ctk.CTkButton(frame, text="حذف تنظیمات و مجوزها ⚠️", fg_color="transparent", border_width=1, border_color="#ef4444", text_color="#ef4444", hover_color="#450a0a", command=self.reset_profile).pack(pady=30)

    def reset_profile(self):
        profile_path = os.path.join(os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.abspath("."), PROFILE_DIR_NAME)
        if os.path.exists(profile_path):
            try:
                shutil.rmtree(profile_path)
                self.lbl_status.configure(text="ریست شد. برنامه را ببندید.", text_color="red")
            except:
                self.lbl_status.configure(text="خطا. مرورگر باز است.", text_color="red")

    def setup_guide_tab(self):
        frame = self.tab_guide
        steps = [
            "۱. در اولین اجرا، دسترسی میکروفون را بدهید.",
            "۲. پنجره به صورت خودکار کاملا مخفی می‌شود.",
            "۳. کلید میانبر (F8) را بزنید و صحبت کنید.",
            "۴. متن با سرعت بالا تایپ می‌شود."
        ]
        ctk.CTkLabel(frame, text="نحوه استفاده:", font=FONT_TITLE, anchor="e", text_color="#3b82f6").pack(pady=(15, 10), padx=10, fill="x")
        for step in steps:
            row = ctk.CTkFrame(frame, fg_color="transparent")
            row.pack(fill="x", pady=5, padx=10)
            ctk.CTkLabel(row, text=step, font=FONT_TEXT, anchor="e", justify="right").pack(side="right")

    def setup_about_tab(self):
        frame = self.tab_about
        lbl_frame = ctk.CTkFrame(frame, fg_color="transparent")
        lbl_frame.pack(pady=(30, 20), fill="x")
        ctk.CTkLabel(lbl_frame, text="طراحی شده با ❤️ برای تایپ سریع‌تر", font=FONT_TEXT, anchor="center").pack()
        self.create_link_button(frame, "🌐 وب‌سایت اصلی", "https://vocaltype.ir")
        self.create_link_button(frame, "💬 ارتباط با پشتیبانی", "https://t.me/pedramkhoshdast")
        self.create_link_button(frame, "📸 اینستاگرام سازنده", "https://instagram.com/pedram_khoshdast")
        ctk.CTkLabel(frame, text="Version 3.2 (Stealth Mode)", text_color="gray", font=FONT_SMALL).pack(side="bottom", pady=10)

    def create_link_button(self, parent, text, url):
        btn = ctk.CTkButton(parent, text=text, font=FONT_TEXT, fg_color="transparent", border_width=1, border_color="#334155", text_color="#e2e8f0", hover_color="#1e293b", anchor="e", command=lambda: webbrowser.open(url))
        btn.pack(pady=5, padx=30, fill="x")

    def start_hotkey_listener(self):
        self.btn_hotkey.configure(text="...", fg_color="#ef4444")
        threading.Thread(target=self._wait_for_key).start()

    def _wait_for_key(self):
        key = keyboard.read_hotkey(suppress=False)
        try: keyboard.remove_hotkey(self.app_logic.hotkey_handler)
        except: pass
        self.app_logic.update_hotkey(key)
        self.btn_hotkey.configure(text=key.upper(), fg_color="#334155")
        self.lbl_status.configure(text="(ذخیره شد)", text_color="gray")

class VocalTypeApp:
    def __init__(self):
        self.config = ConfigManager.load_config()
        self.is_recording = False
        self.hotkey_handler = None
        
        self.ws_clients = set()
        self.loop = None 
        
        self.main_window = MainWindow(self)
        self.overlay = OverlayWindow()
        
        # شروع سرور سوکت
        self.server_thread = threading.Thread(target=self.start_ws_server, daemon=True)
        self.server_thread.start()
        
        # اجرای Tray
        try:
            self.setup_tray()
        except Exception as e:
            print(f"Tray Error: {e}")
        
        self.register_hotkey(self.config["hotkey"])
        
        # راه‌اندازی هوشمند انجین
        self.main_window.after(1000, self._initialize_engine)

    def _initialize_engine(self):
        """راه‌اندازی هوشمند انجین صوتی"""
        # بررسی اینکه آیا انجین باید به صورت دائمی اجرا شود
        if BrowserManager.is_engine_persistent() or BrowserManager.check_existing_engine():
            # اگر از قبل در حال اجراست، فقط اطمینان از وضعیت
            print("Engine should be persistent, checking status...")
            if not BrowserManager.is_engine_running():
                BrowserManager.launch_engine()
        else:
            # اجرای معمولی انجین
            BrowserManager.launch_engine()
        
        # فعال‌سازی سیستم نظارت بر دائمی بودن انجین
        BrowserManager.ensure_engine_persistence()

    def start_ws_server(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        async def run_server():
            async with websockets.serve(self.ws_handler, "localhost", WS_PORT):
                await asyncio.Future()
        try:
            self.loop.run_until_complete(run_server())
        except Exception as e:
            print(f"Server Error: {e}")

    async def ws_handler(self, websocket):
        self.ws_clients.add(websocket)
        try:
            async for message in websocket:
                data = json.loads(message)
                if data['type'] == 'FINAL':
                    self.type_text(data['text'])
                elif data['type'] == 'INTERIM':
                    self.update_overlay_text(data['text'])
                elif data['type'] == 'STATUS':
                    if data['state'] == 'STOPPED':
                        self.on_remote_stop()
                elif data['type'] == 'READY':
                    # انجین آماده است - تضمین دسترسی مداوم به میکروفون
                    print("Engine reported ready - microphone access confirmed")
                    self.on_engine_ready()
        except Exception as e:
            print(f"WebSocket error: {e}")
        finally:
            self.ws_clients.remove(websocket)

    def on_engine_ready(self):
        """وقتی انجین آماده شد - تضمین دسترسی مداوم"""
        # به‌روزرسانی وضعیت انجین
        BrowserManager.save_engine_status(True)
        
        # اگر در حال ضبط هستیم، ادامه بده
        if self.is_recording:
            self.send_ws_command("START")

    def send_ws_command(self, command):
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self._broadcast(json.dumps({'action': command})), self.loop)

    async def _broadcast(self, message):
        """پخش پیام به تمام کلاینت‌ها (بهینه شده)"""
        if not self.ws_clients:
            return
            
        # کپی کلاینت‌ها برای جلوگیری از خطای concurrent modification
        clients_copy = list(self.ws_clients)
        disconnected_clients = []
        
        for client in clients_copy:
            try:
                await client.send(message)
            except Exception as e:
                process_logger.warning(f"WebSocket client disconnect: {e}")
                disconnected_clients.append(client)
        
        # حذف کلاینت‌های قطع شده
        for client in disconnected_clients:
            self.ws_clients.discard(client)

    def type_text(self, text):
        if text and validate_text_input(text):
            time.sleep(0.05)
            safe_keyboard_write(text + " ")
            self.update_overlay_text("... گوش می‌کنم")
        else:
            process_logger.warning("Invalid text input rejected")

    def update_overlay_text(self, text):
        self.main_window.after(0, lambda: self.overlay.update_text(text))

    def on_remote_stop(self):
        self.is_recording = False
        self.main_window.after(0, self.overlay.withdraw)

    def toggle_recording(self):
        if self.is_recording:
            self.stop_recording()
        else:
            self.start_recording()

    def start_recording(self):
        # 🟢 FIXED: مدیریت هوشمند انجین صوتی
        if not self.ws_clients:
            # اگر وصل نیست، بررسی کن که انجین در حال اجراست
            if not BrowserManager.is_engine_running():
                BrowserManager.launch_engine()
                self.update_overlay_text("در حال راه‌اندازی موتور...")
                self.main_window.after(0, self.overlay.show_near_mouse)
                # اگر بعد از 4 ثانیه هنوز وصل نشد، اورلی را ببند که کاربر گیج نشود
                self.main_window.after(4000, lambda: self.overlay.withdraw() if not self.ws_clients else None)
            else:
                self.update_overlay_text("در حال اتصال به موتور...")
                self.main_window.after(0, self.overlay.show_near_mouse)
                # تلاش برای اتصال مجدد (احتمالاً قطع شده)
                threading.Thread(target=self._reconnect_if_needed, daemon=True).start()
            return

        self.is_recording = True
        self.main_window.after(0, self.overlay.show_near_mouse)
        self.main_window.after(0, self.update_overlay_loop)
        
        self.send_ws_command("START")

    def stop_recording(self):
        self.is_recording = False
        self.send_ws_command("STOP")
        self.main_window.after(0, self.overlay.withdraw)

    def update_overlay_loop(self):
        """به‌روزرسانی موقعیت اوورلی (بهینه شده)"""
        if not self.is_recording:
            return
            
        try:
            # کاهش فرکانس به‌روزرسانی برای صرفه‌جویی در CPU
            if not hasattr(self, '_last_overlay_update'):
                self._last_overlay_update = 0
                
            current_time = time.time()
            if current_time - self._last_overlay_update < 0.05:  # 20 FPS کافی است
                self.main_window.after(10, self.update_overlay_loop)
                return
                
            x, y = get_mouse_position()
            self.overlay.geometry(f"+{x + 25}+{y + 25}")
            self._last_overlay_update = current_time
            
            # تنظیم فرکانس مناسب
            self.main_window.after(50, self.update_overlay_loop)
        except Exception as e:
            process_logger.warning(f"Overlay update error: {e}")
            # تلاش مجدد با فاصله کمتر
            self.main_window.after(100, self.update_overlay_loop)

    def _reconnect_if_needed(self):
        """تلاش برای اتصال مجدد به انجین در صورت قطع شدن"""
        max_attempts = 10
        for attempt in range(max_attempts):
            if self.ws_clients:  # اگر وصل شده، خارج شو
                break
            time.sleep(0.5)
            if attempt == max_attempts - 1:
                self.main_window.after(0, lambda: self.update_overlay_text("خطا در اتصال به موتور"))
                self.main_window.after(2000, self.overlay.withdraw)

    def update_hotkey(self, new_key):
        self.config["hotkey"] = new_key
        ConfigManager.save_config(self.config)
        # پاک کردن شورتکات قبلی اگر وجود داشته باشد
        self.unregister_current_hotkey()
        self.register_hotkey(new_key)
    
    

    def unregister_current_hotkey(self):
        if self.hotkey_handler is not None:
            try:
                keyboard.remove_hotkey(self.hotkey_handler)
                self.hotkey_handler = None
                print("✅ شورتکات قبلی با موفقیت حذف شد")
            except Exception as e:
                print(f"⚠️ خطا در حذف شورتکات قبلی: {e}")

    def register_hotkey(self, key_name):
        self.hotkey_handler = keyboard.add_hotkey(key_name, self.toggle_recording, suppress=True)
        print(f"✅ شورتکات با موفقیت ثبت شد: {key_name}")

    def setup_tray(self):
        def show_window(icon, item):
            self.main_window.deiconify()
            self.main_window.lift()
        
        def quit_app(icon, item):
            icon.stop() 
            self.main_window.after(100, self.safe_exit)

        width = 64
        height = 64
        image = Image.new('RGB', (width, height), (15, 23, 42))
        dc = ImageDraw.Draw(image)
        dc.rectangle((0, 0, width, height), fill=(15, 23, 42))
        dc.text((12, 10), "VT", fill="white", font_size=40)

        menu = pystray.Menu(
            pystray.MenuItem("تنظیمات", show_window, default=True),
            pystray.MenuItem("خروج", quit_app)
        )
        
        icon = pystray.Icon("VocalType", image, "VT Assistant", menu)
        threading.Thread(target=icon.run, daemon=True).start()

    def safe_exit(self):
        # 🟢 Clean exit - حفظ وضعیت انجین برای اجراهای بعدی
        BrowserManager.save_engine_status(False)
        try:
            self.main_window.quit()
        finally:
            sys.exit()

    def run(self):
        # راه‌اندازی سرویس نظارت بر پروسه‌ها
        process_manager.start_watchdog()
        
        # نمایش وضعیت اولیه پروسه‌ها
        status = process_manager.get_process_status()
        process_logger.info(f"Initial process status: {json.dumps(status, indent=2)}")
        
        self.main_window.mainloop()

def test_process_management():
    """تست کامل سیستم مدیریت پروسه‌ها"""
    print("=== Process Management Test ===")
    
    # تست وضعیت فعلی
    status = process_manager.get_process_status()
    print(f"Current process count: {status['managed_processes']}")
    
    # تست استرس
    if len(sys.argv) > 1 and sys.argv[1] == "--stress-test":
        process_manager.stress_test_cycles(cycles=3)
        print("Stress test completed. Check vocaltype_processes.log for details.")
        return
    
    # نمایش وضعیت نهایی
    final_status = process_manager.get_process_status()
    print(f"Final process count: {final_status['managed_processes']}")
    print("=== End Test ===")

if __name__ == "__main__":
    # تست مدیریت پروسه‌ها در صورت درخواست
    if len(sys.argv) > 1 and sys.argv[1] in ["--test-processes", "--stress-test"]:
        test_process_management()
        sys.exit(0)
    
    app = VocalTypeApp()
    app.run()