# Certificate Signing Tool with YubiKey/PKCS#11 Support

这个程序实现了使用存储在YubiKey或其他PKCS#11设备中的CA私钥来签发证书的功能。**新增功能**：现在支持CA证书也从PKCS#11设备中读取，实现完全基于硬件密钥的证书签发。

## 支持平台

- Linux (Ubuntu, Debian, RHEL, CentOS等)
- Windows 11/10
- macOS

## 功能说明

该程序等价于以下OpenSSL命令：
```bash
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -extfile server.ext
```

但是CA私钥从PKCS#11设备(如YubiKey)中读取,而不是从文件系统。

**新功能**：CA证书也可以从PKCS#11设备中读取，支持两种模式：
1. **混合模式**：CA证书从文件读取 + CA私钥从PKCS#11设备读取（原有功能）
2. **完全硬件模式**：CA证书和私钥都从PKCS#11设备读取（新增功能）

**增强功能**：
- 自动显示 CA 证书的基本信息（主题、颁发者、有效期、公钥类型等）
- 内置 `-list` 选项，可直接列出 PKCS#11 设备中的所有证书和私钥及其 ID

## 依赖项

### Windows 11/10

#### 必需软件

1. **OpenSSL** (推荐使用 OpenSSL 3.x 或 1.1.1+)

   可以通过以下方式之一安装:

   **选项 A: 使用 vcpkg (推荐)**
   ```powershell
   # 安装 vcpkg
   git clone https://github.com/Microsoft/vcpkg.git
   cd vcpkg
   .\bootstrap-vcpkg.bat

   # 安装 OpenSSL
   .\vcpkg install openssl:x64-windows
   ```

   **选项 B: 下载预编译版本**
   - 从 [https://slproweb.com/products/Win32OpenSSL.html](https://slproweb.com/products/Win32OpenSSL.html) 下载
   - 安装 "Win64 OpenSSL v3.x.x" (完整版,不是 Light 版)
   - 默认安装到 `C:\Program Files\OpenSSL-Win64`

2. **CMake** (3.10 或更高版本)
   - 从 [https://cmake.org/download/](https://cmake.org/download/) 下载
   - 或使用 winget: `winget install Kitware.CMake`

3. **Visual Studio 2022** (或 Visual Studio 2019)
   - 安装 "使用C++的桌面开发" 工作负载
   - 或使用 Visual Studio Build Tools

4. **PKCS#11 模块**

   根据你的设备选择:

   **YubiKey 用户:**
   - 下载并安装 [Yubico PIV Tool](https://developers.yubico.com/yubico-piv-tool/)
   - 默认路径: `C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll`

   **OpenSC (通用 PKCS#11 设备):**
   - 下载并安装 [OpenSC](https://github.com/OpenSC/OpenSC/releases)
   - 默认路径: `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll`

### Linux (Ubuntu/Debian)

#### 必需的软件包

在Ubuntu/Debian系统上：
```bash
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    libssl-dev \
    libengine-pkcs11-openssl \
    opensc \
    pcscd
```

### Linux (RHEL/CentOS)

在RHEL/CentOS系统上：
```bash
sudo yum install -y \
    gcc \
    openssl-devel \
    engine-pkcs11 \
    opensc \
    pcsc-lite
```

### 服务启动

#### Linux

确保PC/SC服务正在运行：
```bash
sudo systemctl start pcscd
sudo systemctl enable pcscd
```

#### Windows

Windows 智能卡服务应该默认运行。如果遇到问题,可以检查:
```powershell
# 检查服务状态
Get-Service SCardSvr

# 启动服务(如果未运行)
Start-Service SCardSvr
```

## 编译

### Windows 11/10

#### 方法 1: 使用提供的批处理脚本 (推荐)

```powershell
# 如果使用 vcpkg
.\build.bat

# 如果使用独立 OpenSSL 安装
$env:OPENSSL_ROOT_DIR="C:\Program Files\OpenSSL-Win64"
.\build.bat
```

#### 方法 2: 手动使用 CMake

```powershell
# 创建构建目录
mkdir build
cd build

# 配置 (使用 vcpkg)
cmake .. -G "Visual Studio 17 2022" -A x64 -DCMAKE_TOOLCHAIN_FILE="[vcpkg root]\scripts\buildsystems\vcpkg.cmake"

# 或者配置 (使用独立 OpenSSL)
cmake .. -G "Visual Studio 17 2022" -A x64 -DOPENSSL_ROOT_DIR="C:\Program Files\OpenSSL-Win64"

# 编译
cmake --build . --config Release

# 可执行文件位于: build\Release\sign_cert.exe
```

### Linux

使用 Makefile (传统方式):
```bash
make
```

或使用 CMake (跨平台方式):
```bash
mkdir build
cd build
cmake ..
make
```

编译成功后会生成 `sign_cert` 可执行文件。

### macOS

```bash
# 安装依赖
brew install openssl opensc

# 使用 CMake 编译
mkdir build
cd build
cmake .. -DOPENSSL_ROOT_DIR=/usr/local/opt/openssl
make
```

## 使用方法

### 基本用法

#### 方式一：混合模式（CA证书从文件读取）

##### Linux/macOS

```bash
./sign_cert -in server.csr -CA ca.crt -out server.crt \
    -pkcs11 /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

##### Windows

```powershell
.\build\Release\sign_cert.exe -in server.csr -CA ca.crt -out server.crt ^
    -pkcs11 "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll" ^
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

#### 方式二：完全硬件模式（CA证书和私钥都从PKCS#11设备读取）

##### Linux/macOS

```bash
./sign_cert -in server.csr -CAcert 01 -out server.crt \
    -pkcs11 /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

##### Windows

```powershell
.\build\Release\sign_cert.exe -in server.csr -CAcert 01 -out server.crt ^
    -pkcs11 "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll" ^
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

或使用 YubiKey 的 PKCS#11 模块:
```powershell
.\build\Release\sign_cert.exe -in server.csr -CAcert 01 -out server.crt ^
    -pkcs11 "C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll" ^
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

### 参数说明

**必需参数：**
- `-in FILE`: 输入的证书签名请求(CSR)文件
- `-CA FILE`: CA证书文件（与 `-CAcert` 互斥，二选一）
- `-CAcert ID`: PKCS#11设备中CA证书的ID（十六进制格式，如：01）（与 `-CA` 互斥，二选一）
- `-out FILE`: 输出的签名证书文件
- `-keyid ID`: PKCS#11设备中私钥的ID（十六进制格式，如：01）

**可选参数：**
- `-pkcs11 FILE`: PKCS#11模块路径（默认：/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so）
- `-pin PIN`: PKCS#11设备的PIN码（如果不提供，会在需要时提示输入）
- `-days N`: 证书有效期天数（默认：365）
- `-extfile FILE`: X.509扩展配置文件

**注意**：
- 使用 `-CA` 参数时，CA证书从文件读取（混合模式）
- 使用 `-CAcert` 参数时，CA证书从PKCS#11设备读取（完全硬件模式）
- 两个参数不能同时使用，必须选择其中一个

### 查找密钥和证书ID

#### 使用内置的 -list 选项（推荐）

程序内置了列出 PKCS#11 设备中所有证书和私钥的功能：

```bash
# Linux/macOS
./sign_cert -list -pin 123456

# Windows
.\build\Release\sign_cert.exe -list -pin 123456

# 可以指定不同的PKCS#11模块
./sign_cert -list -pkcs11 /usr/lib/x86_64-linux-gnu/libykcs11.so -pin 123456
```

输出示例：
```
Listing PKCS#11 Objects
========================
Module: /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so

Found 1 slot(s)

Certificates:
-------------

Certificate 1:
  ID:    01
  Label: Certificate for Digital Signature
  Subject: /C=CN/O=My Company/CN=My CA

Private Keys:
-------------

Private Key 1:
  ID:    01
  Label: Private key for Digital Signature
  Type:  RSA
```

记下证书和密钥的 ID（通常是相同的，这里是 `01`）。

#### 使用 pkcs11-tool（备选方法）

##### Linux/macOS

如果不知道YubiKey中密钥或证书的ID，也可以使用以下命令查看：

查看所有对象（包括证书和密钥）：
```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --list-objects --login
```

仅查看密钥：
```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --list-keys --login
```

查找输出中的 `ID:` 字段。通常CA证书和CA私钥会使用相同的ID。

##### Windows

在 Windows 上，也可以使用程序内置的 `-list` 选项：

```powershell
.\build\Release\sign_cert.exe -list -pin 123456
```

或者使用 OpenSC 工具。OpenSC 安装包已包含 `pkcs11-tool.exe`。

使用 PowerShell 查看所有对象（包括证书和密钥）：
```powershell
# 使用 OpenSC 的 pkcs11-tool
& "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe" `
  --module "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll" `
  --list-objects --login

# 或仅列出密钥
& "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe" `
  --module "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll" `
  --list-keys --login
```

对于 YubiKey,也可以使用 YubiKey Manager:
```powershell
# 列出 PIV 证书和密钥
ykman piv info
ykman piv keys list
```

查找输出中的 `ID:` 字段。通常CA证书和CA私钥会使用相同的ID。

### 扩展配置文件示例

创建一个 `server.ext` 文件：

```ini
[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = nonRepudiation, digitalSignature, keyEncipherment
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = example.com
DNS.2 = www.example.com
IP.1 = 192.168.1.100
```

或者更简单的格式：

```ini
[ v3_ca ]
subjectAltName = DNS:example.com,DNS:www.example.com
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
```

## 完整示例

### 示例一：混合模式（CA证书从文件读取）

#### 1. 准备CSR文件

首先创建一个证书签名请求：

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout server.key \
    -out server.csr -subj "/CN=example.com/O=My Company/C=CN"
```

#### 2. 准备扩展文件

创建 `server.ext`:

```bash
cat > server.ext << EOF
[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = example.com
DNS.2 = www.example.com
EOF
```

#### 3. 使用YubiKey中的CA私钥签发证书（CA证书从文件读取）

```bash
./sign_cert -in server.csr -CA ca.crt -out server.crt \
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

#### 4. 验证生成的证书

```bash
openssl x509 -in server.crt -text -noout
```

### 示例二：完全硬件模式（CA证书和私钥都从PKCS#11设备读取）

#### 1. 准备CSR文件

与示例一相同，创建证书签名请求：

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout server.key \
    -out server.csr -subj "/CN=example.com/O=My Company/C=CN"
```

#### 2. 准备扩展文件

创建 `server.ext`（与示例一相同）

#### 3. 查找PKCS#11设备中的证书和密钥ID

```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --list-objects --login
```

输出示例：
```
Certificate Object; type = X.509 cert
  label:      Certificate for Digital Signature
  subject:    CN=My CA,O=My Company,C=CN
  ID:         01

Private Key Object; RSA
  label:      Private key for Digital Signature
  ID:         01
  Usage:      decrypt, sign, unwrap
```

记下证书和密钥的 ID（通常是相同的，这里是 `01`）。

#### 4. 使用PKCS#11设备中的CA证书和私钥签发证书

```bash
./sign_cert -in server.csr -CAcert 01 -out server.crt \
    -keyid 01 -pin 123456 -days 365 -extfile server.ext
```

**注意**：
- `-CAcert 01` 指定从PKCS#11设备读取ID为01的CA证书
- `-keyid 01` 指定从PKCS#11设备读取ID为01的CA私钥
- 通常证书和私钥使用相同的ID

#### 5. 验证生成的证书

```bash
openssl x509 -in server.crt -text -noout
```

## 故障排除

### 通用问题

#### 1. "Cannot load PKCS11 engine" 错误

**Linux:**
确保已安装 `libengine-pkcs11-openssl` 包：
```bash
sudo apt-get install libengine-pkcs11-openssl
```

**Windows:**
这个错误在 Windows 上不太常见,因为 OpenSSL 引擎机制在 Windows 上工作方式不同。如果遇到此问题:
- 确保 OpenSSL 版本正确安装(推荐 3.x 或 1.1.1+)
- 检查 PKCS#11 模块 DLL 文件是否存在
- 尝试使用绝对路径指定 PKCS#11 模块

#### 2. "Cannot load private key from PKCS11 device" 错误

可能的原因：
- PIN码错误
- 密钥ID不正确
- PKCS#11模块路径不正确
- YubiKey未正确插入或识别

**Linux 解决方法:**
```bash
# 检查YubiKey是否被识别
pcsc_scan

# 列出YubiKey中的对象
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
    --list-objects --login --pin 123456
```

**Windows 解决方法:**
```powershell
# 检查智能卡服务状态
Get-Service SCardSvr

# 检查设备是否被识别
certutil -scinfo

# 使用 OpenSC 工具列出对象
& "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe" `
  --module "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll" `
  --list-objects --login

# 或使用 YubiKey Manager (如果是 YubiKey)
ykman list
ykman piv info
```

### Windows 特定问题

#### 1. CMake 找不到 OpenSSL

**解决方法:**
```powershell
# 方法 1: 设置环境变量
$env:OPENSSL_ROOT_DIR="C:\Program Files\OpenSSL-Win64"

# 方法 2: 在 cmake 命令中指定
cmake .. -G "Visual Studio 17 2022" -A x64 -DOPENSSL_ROOT_DIR="C:\Program Files\OpenSSL-Win64"

# 方法 3: 使用 vcpkg (推荐)
cmake .. -G "Visual Studio 17 2022" -A x64 -DCMAKE_TOOLCHAIN_FILE="C:\path\to\vcpkg\scripts\buildsystems\vcpkg.cmake"
```

#### 2. 运行时缺少 DLL 文件

如果运行 `sign_cert.exe` 时提示缺少 DLL:

```powershell
# 添加 OpenSSL bin 目录到 PATH
$env:PATH += ";C:\Program Files\OpenSSL-Win64\bin"

# 或者将必要的 DLL 复制到可执行文件目录
copy "C:\Program Files\OpenSSL-Win64\bin\libssl-3-x64.dll" build\Release\
copy "C:\Program Files\OpenSSL-Win64\bin\libcrypto-3-x64.dll" build\Release\
```

#### 3. PKCS#11 模块路径问题

Windows 上的常见 PKCS#11 模块位置:
```powershell
# OpenSC (最常用)
C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll

# YubiKey PIV
C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll

# 如果安装在不同位置,可以搜索
Get-ChildItem -Path "C:\Program Files" -Recurse -Filter "*pkcs11*.dll" -ErrorAction SilentlyContinue
```

#### 4. 权限问题

确保以管理员身份运行 PowerShell (某些智能卡操作可能需要)。

### Linux 特定问题

#### 3. PKCS#11模块路径

不同系统的PKCS#11模块路径可能不同：

- Ubuntu/Debian (x86_64): `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so`
- Ubuntu/Debian (i386): `/usr/lib/i386-linux-gnu/opensc-pkcs11.so`
- RHEL/CentOS: `/usr/lib64/pkcs11/opensc-pkcs11.so`

使用以下命令查找：
```bash
find /usr -name "opensc-pkcs11.so" 2>/dev/null
```

或者使用YubiKey的PKCS#11模块：
```bash
find /usr -name "libykcs11.so" 2>/dev/null
```

#### 4. PIN码提示

如果不在命令行中指定PIN码，某些实现会弹出图形界面提示输入PIN。

#### 5. 查看OpenSSL Engine支持

```bash
openssl engine -t -c pkcs11
```

如果输出包含 `pkcs11`，说明PKCS#11 engine已正确安装。

## 安装到系统

### Linux/macOS

```bash
sudo make install
```

这会将程序安装到 `/usr/local/bin/sign_cert`，之后可以在任何位置直接运行：

```bash
sign_cert -in server.csr -CA ca.crt -out server.crt -keyid 01
```

### Windows

可以手动将编译好的可执行文件复制到系统路径:

```powershell
# 复制到用户 bin 目录
$userBin = "$env:USERPROFILE\bin"
if (!(Test-Path $userBin)) { New-Item -ItemType Directory -Path $userBin }
copy build\Release\sign_cert.exe $userBin\

# 添加到 PATH (如果尚未添加)
# 在 "系统属性 > 高级 > 环境变量" 中将 %USERPROFILE%\bin 添加到 PATH

# 或者复制到系统目录 (需要管理员权限)
# copy build\Release\sign_cert.exe "C:\Windows\System32\"
```

之后可以在任何位置直接运行:
```powershell
sign_cert -in server.csr -CA ca.crt -out server.crt -keyid 01
```

## 卸载

### Linux/macOS

```bash
sudo make uninstall
```

### Windows

如果已复制到用户 bin 目录:
```powershell
Remove-Item "$env:USERPROFILE\bin\sign_cert.exe"
```

如果已复制到系统目录 (需要管理员权限):
```powershell
Remove-Item "C:\Windows\System32\sign_cert.exe"
```

## 注意事项

1. **安全性**：避免在命令行中直接输入PIN码，因为它会显示在进程列表和shell历史中。更安全的做法是不指定 `-pin` 参数，让程序或设备提示输入。

2. **序列号文件**：程序会自动创建和维护 `ca.srl` 文件来跟踪证书序列号，就像OpenSSL的 `-CAcreateserial` 选项一样。

3. **扩展配置**：程序会尝试从扩展文件中读取 `v3_req`、`v3_ca` 或 `usr_cert` 段。如果没有找到，会发出警告但仍会继续签发证书。

4. **YubiKey型号**：不同型号的YubiKey支持的功能不同。确保你的YubiKey支持PIV功能并且已正确配置。

## 许可证

本程序为开源软件，可自由使用和修改。

## 技术支持

如果遇到问题，请检查：
1. YubiKey是否正确插入并被系统识别
2. pcscd服务是否运行
3. PKCS#11模块是否正确安装
4. PIN码和密钥ID是否正确
