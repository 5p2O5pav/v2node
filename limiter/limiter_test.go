package limiter

import (
	"strconv"
	"sync"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
)

func TestLimiterConcurrentAccess(t *testing.T) {
	Init()
	tag := "concurrency-test-node"
	users := []panel.UserInfo{{Id: 1, Uuid: "u1", SpeedLimit: 100, DeviceLimit: 2}}
	l := AddLimiter("v2ray", tag, users, map[int]int{1: 1})
	defer DeleteLimiter(tag)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
				}
				ip := "10.0.0." + strconv.Itoa((worker+j)%20)
				l.CheckLimit(format.UserTag(tag, "u1"), ip, true)
				l.GetOnlineDevice()
				if j%100 == 0 {
					l.UpdateDynamicSpeedLimit(tag, "u1", 50, time.Now().Add(time.Hour))
				}
			}
		}(i)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			l.SetAliveList(map[int]int{1: i % 4})
			l.UpdateUser(tag,
				[]panel.UserInfo{{Id: 2, Uuid: "u2", DeviceLimit: 1}},
				[]panel.UserInfo{{Id: 2, Uuid: "u2"}},
				[]panel.UserInfo{{Id: 1, Uuid: "u1", SpeedLimit: 50 + i%10, DeviceLimit: 2}},
			)
		}
	}()

	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
}
