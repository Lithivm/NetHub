package webui

import (
	"os"
	"time"

	"nethub/internal/proc"
)

// webviewExeName 是 WebView2 运行时子进程（浏览器/渲染/GPU 等）的映像名。
const webviewExeName = "msedgewebview2.exe"

// scheduleWorkingSetTrim 在界面收起后稍等片刻再把工作集换出。
//
// 为什么要等一下：收到 hidden 事件时，窗口可能还在藏、最后一帧还在画；等它们安顿下来
// 再换出，免得刚换出的页又被立刻用回去。重复触发无害（多 trim 几次而已）。
func (br *Bridge) scheduleWorkingSetTrim() {
	go func() {
		time.Sleep(400 * time.Millisecond)
		TrimUIWorkingSet()
	}()
}

// TrimUIWorkingSet 把界面进程自身与它的 msedgewebview2 后代进程的工作集换出到页文件。
//
// 这是"降托盘内存"的 C 方案：只换出物理页，**私有提交不变**；唤回时靠软缺页拉回，
// 几乎无感（不像"收起即退出"那样要冷启动几秒）。从进程内部调 GetCurrentProcess 不需要
// 额外权限；对 WebView2 子进程用本地 OpenProcess（同用户，一般都能拿到）。
func TrimUIWorkingSet() {
	proc.TrimWorkingSetSelf()
	for _, pid := range proc.DescendantPIDsByName(uint32(os.Getpid()), webviewExeName) {
		proc.TrimWorkingSet(pid)
	}
}
