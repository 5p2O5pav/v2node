package conf

import (
	"fmt"
	"os"

	"github.com/spf13/viper"
)

const DefaultNodeRetryCount = 1
const DefaultNodeTimeout = 15

type Conf struct {
	LogConfig   LogConfig    `mapstructure:"Log"`
	NodeConfigs []NodeConfig `mapstructure:"Nodes"`
	PprofPort   int          `mapstructure:"PprofPort"`
}

type LogConfig struct {
	Level  string `mapstructure:"Level"`
	Output string `mapstructure:"Output"`
	Access string `mapstructure:"Access"`
}

type AnyTLSFallbackConfig struct {
	Enabled   *bool  `mapstructure:"Enabled"`
	Mode      string `mapstructure:"Mode"`
	StaticDir string `mapstructure:"StaticDir"`
	Index     string `mapstructure:"Index"`
	LocalAddr string `mapstructure:"LocalAddr"`
}

type NodeConfig struct {
	APIHost        string                `mapstructure:"ApiHost"`
	NodeID         int                   `mapstructure:"NodeID"`
	Key            string                `mapstructure:"ApiKey"`
	Timeout        int                   `mapstructure:"Timeout"`
	RetryCount     *int                  `mapstructure:"RetryCount"`
	UDPIdleTimeout uint32                `mapstructure:"UDPIdleTimeout"` // seconds for AnyTLS UDP/UoT idle reaping; 0 = default 120
	AnyTLSFallback *AnyTLSFallbackConfig `mapstructure:"AnyTLSFallback"`
}

func New() *Conf {
	return &Conf{
		LogConfig: LogConfig{
			Level:  "info",
			Output: "",
			Access: "none",
		},
	}
}

func (p *Conf) LoadFromPath(filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open config file error: %s", err)
	}
	defer f.Close()
	v := viper.New()
	v.SetConfigFile(filePath)
	if err := v.ReadInConfig(); err != nil {
		return fmt.Errorf("read config file error: %s", err)
	}
	if err := v.Unmarshal(p); err != nil {
		return fmt.Errorf("unmarshal config error: %s", err)
	}
	for i := range p.NodeConfigs {
		if p.NodeConfigs[i].RetryCount == nil {
			p.NodeConfigs[i].RetryCount = intPtr(DefaultNodeRetryCount)
		}
	}
	return nil
}

func intPtr(v int) *int {
	return &v
}
