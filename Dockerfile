# ============================================
# 多阶段构建 Dockerfile
# 阶段1: 编译 Go WebSocket 服务
# 阶段2: Python 运行环境（Flask + Go 二进制）
# ============================================


# --- 阶段 1: Go 编译 ---
FROM golang:1.22-alpine AS go-builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o chatroom-server .

# --- 阶段 2: 运行镜像 ---
FROM python:3.12-slim

LABEL maintainer="chatroom"
LABEL description="Python Flask + Go WebSocket 聊天室"

# 安装 supervisor 管理双进程
RUN apt-get update && apt-get install -y --no-install-recommends \
    supervisor \
    && rm -rf /var/lib/apt/lists/*

# 创建工作目录
WORKDIR /app

# 安装 Python 依赖
RUN pip install --no-cache-dir flask pyjwt

# 从编译阶段拷贝 Go 二进制
COPY --from=go-builder /build/chatroom-server /app/

# 拷贝应用代码
COPY app.py .
COPY templates/ ./templates/
COPY static/ ./static/

# 初始化 secretKey.txt（运行时可通过挂载覆盖）
RUN python3 -c "import uuid; print(uuid.uuid4())" > /app/secretKey.txt

# 初始化用户数据
RUN echo '{"test":"123456"}' > /app/userDict.json

# Supervisor 配置
RUN mkdir -p /var/log/supervisor
COPY supervisord.conf /etc/supervisor/conf.d/supervisord.conf

EXPOSE 5000 5001

CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/supervisord.conf"]
