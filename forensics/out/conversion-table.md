# 四条核心链接的真实转换结果（由 offline_check.py 调用工作区 packageurl-python 生成）

| 链接 | 角色 | 输入 URL | url2purl 输出 PURL | version | subpath | purl2url repo 推断 |
|---|---|---|---|---|---|---|
| L1 | github-archive-refs-tags | `https://github.com/forge-relay/relay-service/archive/refs/tags/release.tar.gz` | `pkg:github/forge-relay/relay-service@release` | `release` | `` | `https://github.com/forge-relay/relay-service/tree/release` |
| L2 | github-archive-refs-heads | `https://github.com/forge-relay/relay-service/archive/refs/heads/release.tar.gz` | `pkg:github/forge-relay/relay-service@release` | `release` | `` | `https://github.com/forge-relay/relay-service/tree/release` |
| L3 | gitlab-tree-ref-dir | `https://gitlab.com/forge-relay/relay-service/-/tree/release/relay-core` | `pkg:gitlab/forge-relay/relay-service@release#relay-core` | `release` | `relay-core` | `https://gitlab.com/forge-relay/relay-service` |
| L4 | github-commit-sha | `https://github.com/forge-relay/relay-service/commit/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | `pkg:github/forge-relay/relay-service@9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | `` | `https://github.com/forge-relay/relay-service/tree/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` |

## 补充链接（同一归档包，同一脚本转换）

| 链接 | 形态 | 输入 URL | url2purl 输出 PURL | subpath |
|---|---|---|---|---|
| L5 | gitlab-archive | `https://gitlab.com/forge-relay/relay-service/-/archive/release/relay-service-release.tar.gz` | `pkg:gitlab/forge-relay/relay-service@release` | `` |
| L6 | github-tree-ref-dir | `https://github.com/forge-relay/relay-service/tree/release/relay-core` | `pkg:github/forge-relay/relay-service@release#relay-core` | `relay-core` |
| L7 | github-tree-ref-name-only | `https://github.com/forge-relay/relay-service/tree/release` | `pkg:github/forge-relay/relay-service@release` | `` |
