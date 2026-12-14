package proc

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// pEmptyWorkingSet = psapi!EmptyWorkingSet：把进程里"暂不活跃"的物理页换出到页文件。
//
// 注意它在 **psapi.dll**（不是 kernel32）。只影响物理工作集，**不改私有提交**。
// 用户态下对同用户进程可用，对自身用 GetCurrentProcess 伪句柄则无需任何权限。
var (
	psapi            = syscall.NewLazyDLL("psapi.dll")
	pEmptyWorkingSet = psapi.NewProc("EmptyWorkingSet")
)

// TrimWorkingSetSelf 把当前进程的工作集换出。伪句柄，不需要权限。
func TrimWorkingSetSelf() bool {
	h, err := windows.GetCurrentProcess()
	if err != nil {
		return false
	}
	r, _, _ := pEmptyWorkingSet.Call(uintptr(h))
	return r != 0
}

// TrimWorkingSet 把指定 pid 的工作集换出（PROCESS_SET_QUOTA 权限；同用户子进程能拿到）。
// 打不开（进程已退 / 权限不够）就返回 false，调用方按"这一个没做成"处理即可。
func TrimWorkingSet(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	r, _, _ := pEmptyWorkingSet.Call(uintptr(h))
	return r != 0
}
