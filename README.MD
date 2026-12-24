## nim 版本

```
nim --mm:orc --threads:off --passC:-flto --passL:-flto -d:release --passL:-s --passL:-static --opt:speed c main
nim --mm:arc --threads:off --passC:-flto --passL:-flto -d:release --passL:-s --passL:-static --opt:speed c main
```

nim 使用 orc, arc 相比其他gc算法速度更快

注意本地测试时也要threads:off,编译出来的性能略有提升

```
nim --threads:off --mm:arc -d:release --opt:speed c main.nim
```


## c 版本

```
gcc -Wall -std=c17 -flto=auto -static-libstdc++ -static-libgcc --static -Wl,-Bstatic,--gc-sections -O3 -ffunction-sections -fdata-sections main.c -o ngx_log
```


## c++ 版本

```
g++ -Wall -std=c++20 -flto=auto -static-libstdc++ -static-libgcc --static -Wl,-Bstatic,--gc-sections -O3 -ffunction-sections -fdata-sections main.cpp -o ngx_log

```


## Zig 版本

已用 Zig 0.17.1 验证。从项目根目录构建并测试本机程序和两个 Linux 静态可执行文件。

```sh
cd zig
mkdir -p bin/release
zig test main.zig -lc
zig build-exe main.zig -O ReleaseFast -lc -fstrip -femit-bin=bin/release/nginx_log
zig build-exe main.zig -O ReleaseFast -target x86_64-linux-musl -lc -fstrip -femit-bin=bin/release/nginx_log_linux_x86_64
zig build-exe main.zig -O ReleaseFast -target aarch64-linux-musl -lc -fstrip -femit-bin=bin/release/nginx_log_linux_aarch64
```

三种输入方式均读取明文日志，压缩文件由外部工具解压。

```sh
bin/release/nginx_log access.log
bin/release/nginx_log < access.log
gzip -dc access.log*.gz | bin/release/nginx_log
```

普通文件和从头重定向的文件使用 mmap。大于 1 GiB 的文件按 512 MiB 窗口处理，按行对齐，每个窗口完成后解除映射。管道使用两个 32 MiB 缓冲区交替读取和解析，超长行按需扩容。统计表和保存的键占用的内存随不同字段值的数量增加。

线程按完整日志行分工。每个请求的访问次数和发送字节数一起累计，再按哈希分片合并，分别计算两个排行榜。相同数值的排序不固定，第 100 名并列时入选的键也可能不同。

### 对比测试

在 `zig` 目录中运行，前两个参数分别是旧版和新版程序。需要 Python 3，支持明文和 gzip 文件。脚本先比对汇总、各名次的数值和错误行，再交替执行两个版本，报告耗时中位数。逐行比对时允许同值项换序，只有与第 100 名同值的项可以更换键。解压只执行一次，不计入分析耗时。

```sh
python3 bench.py ./main bin/release/nginx_log access.log.gz --rounds 15
python3 bench.py ./main bin/release/nginx_log access.log.gz --rounds 15 --stdin
```

## 日志格式

分析格式为nginx默认配置格式
```
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';

```

非正则匹配，是基于字符分析的匹配，再此格式上后面补充也可正常分析

c版本速度最快，内存占用也最小，nim与c++版本速度相当，比c版本慢40%

测试数据700MB+, 约200万行

| 版本  | 时间  |
| ------ | ------   |
| c     | 1.932s    |
| c++   | 6.086s    |
| nim   | 5.698s    |




