# Certimate 插件示例

自定义市场仓库。每个插件目录与它的 `provider_type` 同名。

## UniFi OS

`unifios` 把证书部署到 UniFi OS 的证书管理接口，流程与 [acme.sh 的 `deploy/unifios.sh`](https://github.com/acmesh-official/acme.sh/blob/master/deploy/unifios.sh) 相同：登录、上传当前证书、设为活动证书，再删除本插件以前为同一域名和同一密钥类型创建的旧条目。手动上传的证书不会被删除。

凭据是一套新的 `unifios` 访问类型：

- 服务地址。UniFi OS Server 默认 `https://localhost:11443`；UDM、UCG 等硬件使用 `https://<设备地址>`（端口 443）。
- 管理员用户名和密码。
- 是否跳过 TLS 校验。管理接口经常是自签名证书，默认跳过。

部署节点没有额外参数。证书名称使用「域名 + rsa 或 ecdsa + 时间戳」。连通性检查只登录并列出现有证书，不会上传或删除。

## GitLab Pages

`gitlab` 把证书安装到 GitLab Pages 的自定义域名，流程与 [acme.sh 的 `deploy/gitlab.sh`](https://github.com/acmesh-official/acme.sh/blob/master/deploy/gitlab.sh) 相同：使用 `PRIVATE-TOKEN` 调用 `PUT /api/v4/projects/:id/pages/domains/:domain`，提交完整证书链和私钥。域名需要已经加在项目的 Pages 设置里。

凭据是一套新的 `gitlab` 访问类型：

- 服务地址。默认 `https://gitlab.com`；自建实例填写根地址，不要带 `/api/v4`。
- 访问令牌。个人、项目或组令牌都可以，只要能修改目标项目的 Pages 域名。
- 是否跳过 TLS 校验。默认校验。只有自建实例使用当前主机不信任的证书时才打开。

部署节点填写项目（数字 ID 或 `group/project` 路径）和 Pages 域名。连通性检查只读取当前用户，不会上传证书。

## 自定义市场

仓库按自定义市场的布局组织：`go.mod` 在根目录，插件在与 `provider_type` 同名的目录。`.github/workflows/ci.yml` 在推送和合并请求上运行测试。`.github/workflows/release.yml` 在推送到 `main` 时发布尚未入库的版本。

发布工作流会构建各平台 ZIP，把它们提交到标签指向的 `build/`，并更新 `index.json` 与 `market/details/`。仓库的 Actions 需要有向 `main` 推送和创建标签的权限。版本号在各插件 `manifest.json` 的 `version` 字段；要发新版本就改这个字段再推到 `main`。

在支持 `release.commit` 的 Certimate 里，用超级管理员打开 **插件 → 管理市场**，填入这个公开 GitHub 仓库的 URL，然后从该来源安装插件。

## 本地检查

```sh
GOWORK=off go test ./...
GOWORK=off go build -o "$(mktemp -d)/" ./...
```
