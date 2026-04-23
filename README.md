# WeChat Message Exporter

一个可直接放在 `wechat-message-exporter` 目录下使用的微信聊天记录导出工具。

功能：

- 支持从本机 `WeChat 4.0` 数据目录解密数据库
- 支持列出全部会话并按序号或用户名选择导出
- 支持群聊导出
- 支持按指定会话、关键字、时间范围导出
- 导出结果默认写入当前目录下的 `exports/`

## 依赖

```bash
pip install -r requirements.txt
```

## 目录

- `data/wechat_decrypted/`：解密后的数据库
- `data/wechat_manifest.json`：解密清单
- `exports/`：聊天记录导出结果

## 1. 解密微信数据库

保持 PC 微信登录并运行：

```bash
python wechat_exporter.py decrypt
```

## 2. 查看可导出的聊天记录

```bash
python wechat_exporter.py list
```

只看群聊：

```bash
python wechat_exporter.py list --chatroom-only
```

按关键字筛选：

```bash
python wechat_exporter.py list --keyword 清华 --keyword 通知群
```

## 3. 导出聊天记录

交互式选择导出：

```bash
python wechat_exporter.py export
```

指定会话导出：

```bash
python wechat_exporter.py export --conversation wxid_ti2q6951yeft22
```

按序号导出：

```bash
python wechat_exporter.py export --index 12 --index 18
```

导出群聊：

```bash
python wechat_exporter.py export --chatroom-only --keyword 通知群
```

指定时间范围导出：

```bash
python wechat_exporter.py export --conversation wxid_ti2q6951yeft22 --start-date 2026-04-01 --end-date 2026-04-23
```

仅导出最近 N 条文本消息：

```bash
python wechat_exporter.py export --conversation wxid_ti2q6951yeft22 --only-text --limit 200
```

## 导出结果

每次导出会生成一个新的批次目录，例如：

```text
exports/
  export_20260423_231500/
    conversation_selection.csv
    export_manifest.json
    张三_wxid_xxx/
      conversation.md
      conversation.csv
      conversation.jsonl
      meta.json
```

其中：

- `conversation.md`：按时间整理后的可读聊天记录
- `conversation.csv`：便于表格分析
- `conversation.jsonl`：便于程序二次处理

## 说明

- 当前 `decrypt` 子命令针对 Windows 下的 `WeChat 4.0` 本地数据库结构。
- 部分消息内容会以 `zstd` 压缩格式存储，脚本已自动解压。
- 若有多个账号目录，请通过 `--account-dir` 指定具体账号。
