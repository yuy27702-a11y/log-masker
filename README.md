# 日志脱敏工具 log-masker

扫描日志并掩码敏感信息：手机号、身份证、银行卡、邮箱、JWT、Bearer Token、键值对密钥（password/token/api_key 等）。

日志泄露敏感信息是高频漏洞：明文手机号、身份证、Token 被打进日志后，一旦日志被越权访问或导出，就是批量个人信息泄露。本工具零依赖、单文件，本地部署即用。

## 快速开始

```bash
# 脱敏输出
python3 log_masker.py app.log

# 脱敏写文件，并看统计
python3 log_masker.py app.log -o clean.log --stats

# 管道使用
cat app.log | python3 log_masker.py

# 巡检模式：发现敏感信息退出码为 1，可挂 CI / 定时任务
python3 log_masker.py app.log --check
```

## 脱敏规则

| 类型 | 示例 | 脱敏后 |
|---|---|---|
| 手机号 | 13812345678 | 138\*\*\*\*5678 |
| 身份证 | 430123199901011234 | 430123\*\*\*\*\*\*\*\*1234 |
| 银行卡 | 6222021234567890123 | 6222\*\*\*\*\*\*\*\*\*\*\*0123 |
| 邮箱 | test123@qq.com | te\*\*\*@qq.com |
| JWT / Bearer | eyJ... / Bearer xxx | [已脱敏] |
| 密钥键值对 | password=xxx | password=[已脱敏] |

普通日志行（订单号、金额、时间）不受影响。

## 测试

```bash
python3 -m unittest test_log_masker -v
```

## 说明

- 仅用 Python 标准库，Python 3.10+ 即可运行，无需安装任何依赖。
- 脱敏是最后一道防线：源头仍应避免把敏感字段打进日志。
