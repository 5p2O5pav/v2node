# v2node
A v2board backend base on moddified xray-core.
一个基于修改版xray内核的V2board节点服务端。

**注意： 本项目需要搭配[修改版V2board](https://github.com/wyx2685/v2board)**

## 软件安装

### 一键安装

```
wget -N https://raw.githubusercontent.com/5p2O5pav/v2node/main/script/install.sh && bash install.sh
```

## 文档

- [AnyTLS Web 回落说明](docs/anytls-web-fallback.md)

## 构建
``` bash
GOEXPERIMENT=jsonv2 go build -v -o build_assets/v2node -trimpath -ldflags "-X 'github.com/wyx2685/v2node/cmd.version=$version' -s -w -buildid="
```

## 发布版本

在 GitHub 仓库的 Releases 页面创建并发布一个 Release，标签格式为 `vX.Y.Z`（例如 `v1.0.0`）。发布后 `.github/workflows/release.yml` 会自动构建各平台版本、生成校验文件并上传到该 Release，安装脚本默认下载最新 Release。普通 push 和 PR 不会触发打包，只有发布 Release 才会运行构建。

## Stars 增长记录

[![Stargazers over time](https://starchart.cc/5p2O5pav/v2node.svg?variant=adaptive)](https://starchart.cc/5p2O5pav/v2node)
