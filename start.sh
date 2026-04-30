#!/bin/bash

# Smart Risk Guardian - 智能风控卫士
# 启动脚本

echo "=========================================="
echo "  Smart Risk Guardian - 智能风控卫士"
echo "=========================================="
echo ""

# 检查Python版本
python_version=$(python3 --version 2>&1 | awk '{print $2}')
echo "Python版本: $python_version"

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# 创建必要的目录
mkdir -p backend/run_logs
mkdir -p frontend

# 安装依赖
echo ""
echo "[1/3] 检查并安装依赖..."
if [ ! -d "backend/venv" ]; then
    echo "创建虚拟环境..."
    python3 -m venv backend/venv
fi

source backend/venv/bin/activate
pip install -q fastapi==0.109.0 uvicorn[standard]==0.27.0 pydantic==2.5.3 python-multipart==0.0.6
echo "✓ 依赖安装完成"

# 启动后端服务
echo ""
echo "[2/3] 启动后端服务..."
cd backend
nohup python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 > run_logs/server.log 2>&1 &
BACKEND_PID=$!

echo "✓ 后端服务启动 (PID: $BACKEND_PID)"
echo "  API文档: http://localhost:8000/docs"
echo "  前端界面: http://localhost:8000/"

# 等待服务启动
sleep 3

# 检查服务状态
if curl -s http://localhost:8000/api/health > /dev/null 2>&1; then
    echo "✓ 服务健康检查通过"
else
    echo "⚠ 服务可能未完全启动，请检查日志"
fi

# 启动完成
echo ""
echo "[3/3] 启动完成!"
echo "=========================================="
echo ""
echo "访问地址:"
echo "  前端界面: http://localhost:8000/"
echo "  API文档:  http://localhost:8000/docs"
echo ""
echo "日志文件: backend/run_logs/server.log"
echo ""
echo "停止服务: kill $BACKEND_PID"
echo "=========================================="

# 保存PID
echo $BACKEND_PID > backend/run_logs/server.pid
