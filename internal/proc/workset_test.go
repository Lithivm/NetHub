package proc

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TrimWorkingSetSelf 用的是 GetCurrentProcess 伪句柄，任何权限下都该成功；
// 失败说明 API 绑定错了（那托盘降内存就整个失效，所以钉一下）。
func TestTrimWorkingSetSelf(t *testing.T) {
	if !TrimWorkingSetSelf() {
		t.Fatal("对自己换出工作集失败（EmptyWorkingSet 绑定有问题？）")
	}
}

// DescendantPIDsByName 必须找得到**孙**进程（WebView2 吃内存的渲染/GPU 进程就是孙进程），
// 只数直接孩子是不够的 —— 数漏了换出就没效果，所以钉住"能穿过中间层找到孙进程"。
func TestDescendantPIDsByName(t *testing.T) {
	// 造孙进程链：本测试 → cmd.exe（子）→ timeout.exe（孙）
	cmd := exec.Command("cmd.exe", "/c", "start", "/wait", "timeout", "/t", "10", "/nobreak")
	if err := cmd.Start(); err != nil {
		t.Fatalf("起子进程失败: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	me := uint32(os.Getpid())
	deadline := time.Now().Add(4 * time.Second)
	for {
		grand := DescendantPIDsByName(me, "timeout.exe")
		if len(grand) > 0 {
			// 证明确实是"孙"不是"子"：直接子进程按同一个名字数应为 0
			if direct := ChildrenByName(me, "timeout.exe"); direct != 0 {
				t.Fatalf("timeout.exe 应是孙进程，却直接挂在测试进程下（%d）—— Descendant 没用上", direct)
			}
			if !TrimWorkingSet(grand[0]) {
				t.Fatalf("对孙进程 %d 换出工作集失败", grand[0])
			}
			t.Logf("找到孙进程 timeout.exe pid=%d 并换出成功", grand[0])
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("4 秒内没找到孙进程 timeout.exe（DescendantPIDsByName 可能只数了直接孩子）")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
