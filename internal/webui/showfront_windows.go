package webui

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 把界面窗口从后台/隐藏状态抬到最前。
//
// Wails 的 WindowShow 只做 ShowWindow(SW_SHOW) + SetForegroundWindow；界面进程是被管道
// 请求叫醒的，没有收到用户输入，Windows 的前台锁会把 SetForegroundWindow 挡掉，
// 表现就是"点托盘后窗口出现在最底层"。
//
// 这里补三件事：SW_RESTORE 恢复；topmost→notopmost 把 z 序顶到最上；
// AttachThreadInput 借前台线程的输入队列再 SetForegroundWindow（经典绕前台锁做法）。
var (
	pFindWindowW              = user32.NewProc("FindWindowW")
	pShowWindow               = user32.NewProc("ShowWindow")
	pSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	pBringWindowToTop         = user32.NewProc("BringWindowToTop")
	pSetFocus                 = user32.NewProc("SetFocus")
	pSetActiveWindow          = user32.NewProc("SetActiveWindow")
	pGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	pGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	pAttachThreadInput        = user32.NewProc("AttachThreadInput")
	pSetWindowPos             = user32.NewProc("SetWindowPos")
	pAllowSetForegroundWindow = user32.NewProc("AllowSetForegroundWindow")
)

// AllowAnyForeground 让任意进程（这里就是界面进程）有权设置前台窗口。
// 由引擎在「用户点了托盘 / 再双击一次」时调用；尽力而为，失败不影响后续尝试。
func AllowAnyForeground() {
	const asfwAny = ^uintptr(0) // ASFW_ANY = -1
	pAllowSetForegroundWindow.Call(asfwAny)
}

func selfMainWindow() uintptr {
	cls, _ := syscall.UTF16PtrFromString("wailsWindow")
	h, _, _ := pFindWindowW.Call(0, uintptr(unsafe.Pointer(cls)))
	if h == 0 {
		return 0
	}
	var pid uint32
	pGetWindowThreadProcessId.Call(h, uintptr(unsafe.Pointer(&pid)))
	if pid != windows.GetCurrentProcessId() {
		return 0
	}
	return h
}

// forceForegroundSelf 把本进程的界面窗口抬到最前（见文件头注释）。
func forceForegroundSelf() {
	hwnd := selfMainWindow()
	if hwnd == 0 {
		return
	}
	const (
		swRestore       = 9
		hwndTopmost     = ^uintptr(0) // -1
		hwndNotTopmost  = ^uintptr(1) // -2
		swpNoMoveNoSize = 0x0002 | 0x0001
		swpShowWindow   = 0x0040
	)
	pShowWindow.Call(hwnd, swRestore)
	pSetWindowPos.Call(hwnd, hwndTopmost, 0, 0, 0, 0, swpNoMoveNoSize|swpShowWindow)
	pSetWindowPos.Call(hwnd, hwndNotTopmost, 0, 0, 0, 0, swpNoMoveNoSize)

	cur := windows.GetCurrentThreadId()
	fg, _, _ := pGetForegroundWindow.Call()
	var fgTID uint32
	if fg != 0 {
		pGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&fgTID)))
	}
	attached := false
	if fgTID != 0 && fgTID != cur {
		if r, _, _ := pAttachThreadInput.Call(uintptr(cur), uintptr(fgTID), 1); r != 0 {
			attached = true
		}
	}
	pBringWindowToTop.Call(hwnd)
	pSetForegroundWindow.Call(hwnd)
	pSetFocus.Call(hwnd)
	pSetActiveWindow.Call(hwnd)
	if attached {
		pAttachThreadInput.Call(uintptr(cur), uintptr(fgTID), 0)
	}
}
