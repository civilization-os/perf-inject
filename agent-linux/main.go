package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type FoldedStack struct {
	Stack string  `json:"stack"`
	Value float64 `json:"value"`
}

type IngestPayload struct {
	SessionID       string        `json:"sessionId"`
	HostID          string        `json:"hostId"`
	PID             int           `json:"pid"`
	ProcessName     string        `json:"processName"`
	Timestamp       int64         `json:"timestamp"`
	CPUPercent      float64       `json:"cpuPercent"`
	MemMB           float64       `json:"memMb"`
	ActiveThreads   int           `json:"activeThreads"`
	AgentCPUPercent float64       `json:"agentCpuPercent"`
	AgentMemMB      float64       `json:"agentMemMb"`
	HostIdlePercent float64       `json:"hostIdlePercent"`
	DroppedSamples  int           `json:"droppedSamples"`
	FoldedStacks    []FoldedStack `json:"foldedStacks"`
}

func readProcStatTotalIdle() (total, idle uint64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 {
		return 0, 0
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 5 {
		return 0, 0
	}
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	return total, idle
}

func readPidCpuTicks(pid int) uint64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	rparen := strings.LastIndex(s, ")")
	if rparen < 0 || rparen+2 >= len(s) {
		return 0
	}
	rest := strings.Fields(s[rparen+2:])
	if len(rest) < 15 {
		return 0
	}
	utime, _ := strconv.ParseUint(rest[11], 10, 64)
	stime, _ := strconv.ParseUint(rest[12], 10, 64)
	return utime + stime
}

func readPidInfo(pid int) (comm string, rssMb float64, threads int) {
	comm = fmt.Sprintf("pid-%d", pid)
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			comm = t
		}
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					kb, _ := strconv.ParseFloat(fields[1], 64)
					rssMb = kb / 1024.0
				}
			} else if strings.HasPrefix(line, "Threads:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					threads, _ = strconv.Atoi(fields[1])
				}
			}
		}
	}
	if threads == 0 {
		if entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid)); err == nil {
			threads = len(entries)
		}
	}
	return comm, rssMb, threads
}

func collectStacks(pid int, comm string) []FoldedStack {
	// 优先尝试读取线程内核栈 (/proc/<pid>/task/<tid>/stack) + wchan，免依赖外部工具且零侵入
	stackCounts := map[string]float64{}
	taskDir := fmt.Sprintf("/proc/%d/task", pid)
	entries, err := os.ReadDir(taskDir)
	if err == nil {
		for _, ent := range entries {
			tid := ent.Name()
			tComm := comm
			if cb, err := os.ReadFile(filepath.Join(taskDir, tid, "comm")); err == nil {
				if t := strings.TrimSpace(string(cb)); t != "" {
					tComm = t
				}
			}
			var frames []string
			frames = append(frames, comm, tComm)

			if sb, err := os.ReadFile(filepath.Join(taskDir, tid, "stack")); err == nil {
				lines := strings.Split(strings.TrimSpace(string(sb)), "\n")
				// /proc/<tid>/stack 从栈顶到栈底，反转为 root -> leaf
				for i := len(lines) - 1; i >= 0; i-- {
					line := strings.TrimSpace(lines[i])
					if line == "" {
						continue
					}
					if idx := strings.Index(line, "] "); idx >= 0 {
						fn := strings.TrimSpace(line[idx+2:])
						if plus := strings.Index(fn, "+"); plus > 0 {
							fn = fn[:plus]
						}
						if fn != "" {
							frames = append(frames, fn)
						}
					}
				}
			} else if wb, err := os.ReadFile(filepath.Join(taskDir, tid, "wchan")); err == nil {
				w := strings.TrimSpace(string(wb))
				if w != "" && w != "0" {
					frames = append(frames, w)
				} else {
					frames = append(frames, "userspace_running")
				}
			}

			key := strings.Join(frames, ";")
			stackCounts[key] += 1
		}
	}

	// 若 perf 可用且允许短采样，补充用户态热点
	if len(stackCounts) == 0 {
		out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			stackCounts[strings.TrimSpace(string(out))+";active_sample"] = 1
		}
	}

	res := make([]FoldedStack, 0, len(stackCounts))
	for k, v := range stackCounts {
		res = append(res, FoldedStack{Stack: k, Value: v})
	}
	return res
}

func pickTopPid() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return os.Getpid()
	}
	bestPid := os.Getpid()
	bestTicks := uint64(0)
	selfPid := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == selfPid {
			continue
		}
		ticks := readPidCpuTicks(pid)
		if ticks > bestTicks {
			bestTicks = ticks
			bestPid = pid
		}
	}
	return bestPid
}

func main() {
	sessionID := flag.String("session-id", "", "PerfInject session ID")
	hostID := flag.String("host-id", "", "PerfInject host ID")
	ingestURL := flag.String("ingest-url", "http://127.0.0.1:14580/api/bridge/ingest", "Bridge ingest HTTP URL")
	token := flag.String("token", "", "Optional Bearer token")
	pidFlag := flag.Int("pid", 0, "Target PID (0 = auto top CPU process)")
	httpAddr := flag.String("http-address", ":7071", "Local status HTTP port")
	intervalSec := flag.Int("interval", 5, "Report interval seconds")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"agent":"perf-inject-agent"}`))
	})
	go func() {
		_ = http.ListenAndServe(*httpAddr, mux)
	}()

	selfPid := os.Getpid()
	numCPU := float64(runtime.NumCPU())
	if numCPU < 1 {
		numCPU = 1
	}

	prevTotal, prevIdle := readProcStatTotalIdle()
	prevSelfTicks := readPidCpuTicks(selfPid)
	targetPid := *pidFlag
	if targetPid == 0 {
		targetPid = pickTopPid()
	}
	prevTargetTicks := readPidCpuTicks(targetPid)

	client := &http.Client{Timeout: 8 * time.Second}
	ticker := time.NewTicker(time.Duration(*intervalSec) * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if *pidFlag == 0 {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", targetPid)); err != nil {
				targetPid = pickTopPid()
				prevTargetTicks = readPidCpuTicks(targetPid)
			}
		}

		curTotal, curIdle := readProcStatTotalIdle()
		curSelfTicks := readPidCpuTicks(selfPid)
		curTargetTicks := readPidCpuTicks(targetPid)

		deltaTotal := float64(curTotal - prevTotal)
		deltaIdle := float64(curIdle - prevIdle)
		hostIdlePct := 50.0
		targetCpuPct := 0.0
		agentCpuPct := 0.1

		if deltaTotal > 0 {
			hostIdlePct = (deltaIdle / deltaTotal) * 100.0
			targetCpuPct = (float64(curTargetTicks-prevTargetTicks) / deltaTotal) * 100.0 * numCPU
			agentCpuPct = (float64(curSelfTicks-prevSelfTicks) / deltaTotal) * 100.0 * numCPU
			if targetCpuPct > 100 {
				targetCpuPct = 100
			}
		}

		prevTotal, prevIdle = curTotal, curIdle
		prevSelfTicks = curSelfTicks
		prevTargetTicks = curTargetTicks

		comm, rssMb, threads := readPidInfo(targetPid)
		_, agentMemMb, _ := readPidInfo(selfPid)
		stacks := collectStacks(targetPid, comm)

		payload := IngestPayload{
			SessionID:       *sessionID,
			HostID:          *hostID,
			PID:             targetPid,
			ProcessName:     comm,
			Timestamp:       time.Now().UnixMilli(),
			CPUPercent:      targetCpuPct,
			MemMB:           rssMb,
			ActiveThreads:   threads,
			AgentCPUPercent: agentCpuPct,
			AgentMemMB:      agentMemMb,
			HostIdlePercent: hostIdlePct,
			DroppedSamples:  0,
			FoldedStacks:    stacks,
		}

		body, _ := json.Marshal(payload)
		req, err := http.NewRequest("POST", *ingestURL, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if *token != "" {
			req.Header.Set("Authorization", "Bearer "+*token)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}
}
