// Package autostart 管理开机自启。
//
// 用「计划任务 + 最高权限」而不是 HKCU\Run：
// WinDivert 需要管理员才能加载，而 Run 键拉起的进程是普通权限，
// 只能靠程序自己再提权一次弹 UAC —— 每次开机都要手点一下，不可接受。
// 计划任务设 RunLevel=HighestAvailable，开机静默拿到管理员令牌。
package autostart

import (
	"fmt"
	"nethub/internal/winrun"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

const (
	// TaskName 计划任务名。
	TaskName = "NetHub"
	// RunKeyPath / RunValueName 早期版本用的注册表自启位置，现在只用来清理。
	RunKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	RunValueName = "NetHub"
)

// Enabled 计划任务是否存在。
func Enabled() bool {
	err := winrun.Command("schtasks", "/query", "/tn", TaskName).Run()
	return err == nil
}

// Silent 报"开机自启是不是静默（托盘）形态"：读已装任务 XML 的 Arguments。
// 以**任务本身**为准而不是另存一份配置 —— 用户直接用 schtasks 改过也只认现实。
func Silent() bool {
	out, err := winrun.Command("schtasks", "/query", "/tn", TaskName, "/xml").CombinedOutput()
	if err != nil {
		return false
	}
	return xmlHasHiddenArg(string(out))
}

// xmlHasHiddenArg 在任务 XML 里找 -hidden 参数（UTF-16 解出来的字符串可能被转义成 &quot; 等，
// 这里只关心参数本身，所以做一次简单包含判断即可）。
func xmlHasHiddenArg(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		if !strings.Contains(line, "<Arguments>") {
			continue
		}
		if strings.Contains(line, "-hidden") {
			return true
		}
	}
	return false
}

// Detail 返回计划任务的关键设置，用于界面展示。
func Detail() string {
	out, err := winrun.Command("schtasks", "/query", "/tn", TaskName, "/xml").CombinedOutput()
	if err != nil {
		return "（未安装）"
	}
	s := string(out)
	var parts []string
	if strings.Contains(s, "HighestAvailable") {
		parts = append(parts, "最高权限")
	}
	if sec, ok := delaySecondsFromXML(s); ok {
		if sec > 0 {
			parts = append(parts, fmt.Sprintf("登录后延迟 %d 秒", sec))
		} else {
			parts = append(parts, "登录后立即启动")
		}
	}
	if strings.Contains(s, "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>") {
		parts = append(parts, "无运行时长上限")
	}
	if xmlHasHiddenArg(s) {
		parts = append(parts, "静默启动（托盘）")
	}
	if len(parts) == 0 {
		return "（已安装）"
	}
	return "（" + strings.Join(parts, "，") + "）"
}

// DelaySeconds 从已安装的计划任务里读回实际的登录后延迟（秒）。
// 第二个返回值为 false 表示任务不存在或 XML 读不出来。
func DelaySeconds() (int, bool) {
	out, err := winrun.Command("schtasks", "/query", "/tn", TaskName, "/xml").CombinedOutput()
	if err != nil {
		return 0, false
	}
	return delaySecondsFromXML(string(out))
}

// delaySecondsFromXML 从任务 XML 里抠出 <Delay>PT20S</Delay> 这类 ISO8601 时长。
// 没有 Delay 元素 = 0（不延迟）。
func delaySecondsFromXML(xml string) (int, bool) {
	i := strings.Index(xml, "<Delay>")
	if i < 0 {
		return 0, true
	}
	i += len("<Delay>")
	j := strings.Index(xml[i:], "</Delay>")
	if j < 0 {
		return 0, false
	}
	return parseISO8601(strings.TrimSpace(xml[i : i+j]))
}

// parseISO8601 只解析我们要用到的那几种形态：PT20S / PT1M30S / PT1H2M3S。
func parseISO8601(s string) (int, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "PT") {
		return 0, false
	}
	total, num := 0, 0
	sawDigit, sawUnit := false, false
	for _, r := range s[2:] {
		switch {
		case r >= '0' && r <= '9':
			num = num*10 + int(r-'0')
			sawDigit = true
		case r == 'H' || r == 'M' || r == 'S':
			if !sawDigit {
				return 0, false
			}
			sawUnit = true
			switch r {
			case 'H':
				total += num * 3600
			case 'M':
				total += num * 60
			default:
				total += num
			}
			num, sawDigit = 0, false
		default:
			return 0, false
		}
	}
	// 数字后面没跟单位（"PT20"）= 残缺；一个单位都没有（"PT"）= 空时长。
	// 两者都不是合法的 ISO8601，按解析失败算 —— 否则任务 XML 被截断时会
	// 静默当成“不延迟”处理。
	if sawDigit || !sawUnit {
		return 0, false
	}
	return total, true
}

// iso8601Duration 把秒数写成 ISO8601 时长；0 返回空串（调用方据此**整段省略** Delay 元素）。
func iso8601Duration(sec int) string {
	if sec <= 0 {
		return ""
	}
	h, m, s := sec/3600, (sec%3600)/60, sec%60
	out := "PT"
	if h > 0 {
		out += fmt.Sprintf("%dH", h)
	}
	if m > 0 {
		out += fmt.Sprintf("%dM", m)
	}
	if s > 0 || (h == 0 && m == 0) {
		out += fmt.Sprintf("%dS", s)
	}
	return out
}

// Enable 安装计划任务（delaySec = 登录后延迟秒数，0 = 立即启动），
// 并清掉历史遗留的 HKCU\Run 值避免双实例。
//
// silent = 静默启动：任务的命令行带 -hidden，界面起来直接收在托盘里（不弹主窗口）。
// 它只是**任务参数**，不写进 config.yaml —— 换一份配置不该把"这台机器怎么开机启动"换掉，
// 与 autostart 本身（任务存在与否）同一套语义。
func Enable(delaySec int, silent bool) error {
	removeRunValue()

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if abs, e := filepath.Abs(exe); e == nil {
		exe = abs
	}

	// schtasks 只吃 UTF-16LE + BOM 的 XML
	tmp, err := os.CreateTemp("", "nethub-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(utf16BOM(taskXML(exe, filepath.Dir(exe), delaySec, silent))); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()

	out, err := winrun.Command("schtasks", "/create", "/f", "/tn", TaskName, "/xml", tmp.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /create: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Disable 删除计划任务（不存在也算成功）。
func Disable() error {
	removeRunValue()
	out, err := winrun.Command("schtasks", "/delete", "/f", "/tn", TaskName).CombinedOutput()
	if err != nil {
		s := string(out)
		if strings.Contains(s, "找不到") || strings.Contains(s, "cannot find") ||
			strings.Contains(s, "does not exist") || strings.Contains(s, "错误") {
			return nil
		}
		return fmt.Errorf("schtasks /delete: %v (%s)", err, strings.TrimSpace(s))
	}
	return nil
}

func utf16BOM(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2+len(u)*2)
	b = append(b, 0xFF, 0xFE)
	for _, v := range u {
		b = append(b, byte(v), byte(v>>8))
	}
	return b
}

// taskXML：ExecutionTimeLimit=PT0S 是必须的（默认 PT72H，跑满 3 天会被计划任务掐死）；
// DisallowStartIfOnBatteries=false 是必须的（笔记本用电池时否则根本不启动）。
// delaySec = 0 时**整段省略** Delay（写成 <Delay>PT0S</Delay> 虽然也算合法，
// 但省略最不容易被 schtasks 挑刺）。
//
// RestartOnFailure 是**被外部结束/崩了之后自动拉起**（与服务的失败恢复对齐，2026-10-16 补）：
// 现场那台 Vendor.HIS.Launcher 会按进程名杀进程，GUI 形态下被杀之后没人会再去点一下。
// Interval=PT1M 是计划任务的最小粒度（秒级做不到），Count=3 就是**熔断**：
// 拉起 3 次仍失败就不再拉（对“配置坏了导致的启动即崩”，不能无限重启把网络反复搞断）。
func taskXML(exe, dir string, delaySec int, silent bool) string {
	args := ""
	if silent {
		args = "\n      <Arguments>-hidden</Arguments>"
	}
	delay := ""
	if d := iso8601Duration(delaySec); d != "" {
		delay = "\n      <Delay>" + d + "</Delay>"
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>NetHub 内网隧道代理：拦截内网网段并转发到 gost 链路</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>` + delay + `
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + xmlEsc(exe) + `</Command>` + args + `
      <WorkingDirectory>` + xmlEsc(dir) + `</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

// ClearLegacyRunValue 清掉早期版本写在 HKCU\Run 里的自启值。
//
// 单独导出是因为它是**第三份**自启来源：HKCU\Run 既不经过计划任务、也不经过服务的
// StartType，两条互斥逻辑都管不到它。早期（Run 键时代）留下的值会让机器上凭空多一份
// 登录自启，症状与"两个自启都开着"完全一样（开机有人抢引擎）。
// 启用服务形态自启时顺手清一次（2026-11-16 排查确认这条路径当时没有清理）。
func ClearLegacyRunValue() { removeRunValue() }

func removeRunValue() {
	k, err := registry.OpenKey(registry.CURRENT_USER, RunKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue(RunValueName)
}
