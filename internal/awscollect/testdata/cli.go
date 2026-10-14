// Synthetic external CLI for account-free tests; never an AWS capture.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type reply struct {
	Operation   string            `json:"operation"`
	Stdout      string            `json:"stdout"`
	Stderr      string            `json:"stderr"`
	Exit        int               `json:"exit"`
	SleepMillis int               `json:"sleep_millis"`
	Required    map[string]string `json:"required"`
	Absent      []string          `json:"absent"`
}

func main() {
	if mode := os.Getenv("GHOSTID_AWS_PROCESS_FAULT"); mode != "" {
		switch mode {
		case "sleep":
			time.Sleep(10 * time.Second)
		case "overflow":
			fmt.Print(strings.Repeat("x", 2<<20))
		case "error":
			fmt.Fprint(os.Stderr, `{"Code":"AccessDenied","Message":"SECRET_SENTINEL"}`)
			os.Exit(254)
		}
		return
	}
	path := os.Getenv("GHOSTID_AWS_FIXTURE")
	b, err := os.ReadFile(path)
	var replies []reply
	if err != nil || json.Unmarshal(b, &replies) != nil {
		invalid()
	}
	state := path + ".state"
	data, _ := os.ReadFile(state)
	i, _ := strconv.Atoi(string(data))
	if i >= len(replies) {
		invalid()
	}
	r := replies[i]
	op := ""
	if len(os.Args) > 1 {
		op = os.Args[1]
	}
	if op != "--version" && len(os.Args) > 2 {
		op += ":" + os.Args[2]
	}
	if op != r.Operation {
		invalid()
	}
	for k, v := range r.Required {
		if os.Getenv(k) != v {
			invalid()
		}
	}
	for _, k := range r.Absent {
		if _, exists := os.LookupEnv(k); exists {
			invalid()
		}
	}
	if os.WriteFile(state, []byte(strconv.Itoa(i+1)), 0600) != nil {
		invalid()
	}
	log, err := os.OpenFile(path+".log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		invalid()
	}
	json.NewEncoder(log).Encode(os.Args[1:])
	log.Close()
	if r.SleepMillis > 0 {
		time.Sleep(time.Duration(r.SleepMillis) * time.Millisecond)
	}
	fmt.Fprint(os.Stdout, r.Stdout)
	fmt.Fprint(os.Stderr, r.Stderr)
	os.Exit(r.Exit)
}

func invalid() {
	fmt.Fprint(os.Stderr, `{"Code":"InvalidConfigError","Message":"synthetic fixture mismatch"}`)
	os.Exit(253)
}
