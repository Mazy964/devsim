#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
DHCP优化测试脚本（手工压测，需要真网卡 + scapy + 管理员权限）

测试全局DHCP嗅探管理器的功能：
1. 单设备DHCP请求
2. 多设备批量DHCP请求（模拟1024设备）

运行（在项目根目录下）：
    python tests\\test_dhcp_optimization.py
"""

import os
import sys
import time
import threading

# 应用源码在 ROOT/src 下（源码按 src/scripts/docs/tests 分组）
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))

from CDHCPModbusServer import CDHCPClient, list_network_interfaces

def test_single_device():
    """测试单设备DHCP请求"""
    print("=" * 60)
    print("测试1：单设备DHCP请求")
    print("=" * 60)
    
    # 列出可用接口
    interfaces = list_network_interfaces()
    if not interfaces:
        print("错误：未找到可用网络接口")
        return False
    
    interface = interfaces[0]
    print(f"使用网络接口: {interface}")
    
    # 创建DHCP客户端
    client = CDHCPClient(interface, mac_address="00:00:5E:00:53:AA", device_name="TestDevice001")
    
    # 启动客户端
    client.start()
    
    # 等待IP获取
    max_wait = 30  # 最多等待30秒
    start_time = time.time()
    while time.time() - start_time < max_wait:
        ip = client.get_ip()
        if ip:
            elapsed = time.time() - start_time
            print(f"✓ DHCP获取IP成功: {ip} (耗时: {elapsed:.2f}秒)")
            client.stop()
            return True
        time.sleep(0.5)
    
    print("✗ DHCP获取IP超时")
    client.stop()
    return False

def test_multiple_devices(device_count=10):
    """
    测试多设备批量DHCP请求
    
    :param device_count: 设备数量
    """
    print("\n" + "=" * 60)
    print(f"测试2：多设备批量DHCP请求（{device_count}个设备）")
    print("=" * 60)
    
    # 列出可用接口
    interfaces = list_network_interfaces()
    if not interfaces:
        print("错误：未找到可用网络接口")
        return False
    
    interface = interfaces[0]
    print(f"使用网络接口: {interface}")
    
    # 创建多个DHCP客户端
    clients = []
    start_time = time.time()
    
    print(f"正在创建{device_count}个DHCP设备...")
    for i in range(device_count):
        mac = f"00:00:5E:00:53:{i:02X}"
        name = f"TestDevice{i:03d}"
        client = CDHCPClient(interface, mac_address=mac, device_name=name)
        client.start()
        clients.append(client)
    
    print(f"✓ 已创建{device_count}个DHCP设备")
    
    # 等待所有设备获取IP
    print(f"等待所有设备获取IP（最多60秒）...")
    success_count = 0
    timeout_count = 0
    check_start = time.time()
    
    while time.time() - check_start < 60:
        success_count = sum(1 for c in clients if c.get_ip())
        if success_count == device_count:
            elapsed = time.time() - start_time
            print(f"✓ 所有{device_count}个设备已获取IP (总耗时: {elapsed:.2f}秒)")
            print(f"  平均每设备耗时: {elapsed/device_count:.2f}秒")
            # 停止所有客户端
            for client in clients:
                client.stop()
            return True
        time.sleep(0.5)
    
    timeout_count = device_count - success_count
    elapsed = time.time() - start_time
    print(f"✗ 部分设备获取IP超时:")
    print(f"  成功: {success_count}/{device_count}")
    print(f"  超时: {timeout_count}/{device_count}")
    print(f"  总耗时: {elapsed:.2f}秒")
    
    # 停止所有客户端
    for client in clients:
        client.stop()
    
    return False

def test_performance_comparison():
    """测试性能对比：小规模vs大规模"""
    print("\n" + "=" * 60)
    print("测试3：性能对比（小规模 vs 大规模）")
    print("=" * 60)
    
    interfaces = list_network_interfaces()
    if not interfaces:
        print("错误：未找到可用网络接口")
        return False
    
    interface = interfaces[0]
    
    # 小规模测试（10个设备）
    print("\n--- 小规模测试（10个设备） ---")
    small_start = time.time()
    small_success = test_multiple_devices(10)
    small_time = time.time() - small_start
    
    # 大规模测试（50个设备）
    print("\n--- 大规模测试（50个设备） ---")
    large_start = time.time()
    large_success = test_multiple_devices(50)
    large_time = time.time() - large_start
    
    # 性能对比
    print("\n性能对比结果：")
    print(f"  小规模（10设备）: {'✓ 成功' if small_success else '✗ 失败'}, 耗时: {small_time:.2f}秒")
    print(f"  大规模（50设备）: {'✓ 成功' if large_success else '✗ 失败'}, 耗时: {large_time:.2f}秒")
    print(f"  平均性能比: {large_time/small_time:.2f}x")
    
    return small_success and large_success

def main():
    """主测试函数"""
    print("\nDHCP优化测试程序")
    print("本程序测试全局DHCP嗅探管理器的功能和性能\n")
    
    # 测试1：单设备DHCP请求
    result1 = test_single_device()
    
    # 测试2：多设备批量DHCP请求（10个设备）
    result2 = test_multiple_devices(10)
    
    # 测试3：性能对比
    result3 = test_performance_comparison()
    
    # 测试结果汇总
    print("\n" + "=" * 60)
    print("测试结果汇总")
    print("=" * 60)
    print(f"测试1（单设备DHCP）: {'✓ 通过' if result1 else '✗ 失败'}")
    print(f"测试2（10设备批量）: {'✓ 通过' if result2 else '✗ 失败'}")
    print(f"测试3（性能对比）: {'✓ 通过' if result3 else '✗ 失败'}")
    
    all_passed = result1 and result2 and result3
    print(f"\n总体结果: {'✓ 所有测试通过' if all_passed else '✗ 部分测试失败'}")
    
    return all_passed

if __name__ == "__main__":
    try:
        success = main()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print("\n\n测试被用户中断")
        sys.exit(1)
    except Exception as e:
        print(f"\n\n测试异常: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
