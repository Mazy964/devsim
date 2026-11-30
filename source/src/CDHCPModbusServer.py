# -*- coding: utf-8 -*-
"""CDHCPModbusServer 拆分后的兼容入口：重新导出所有引擎符号，并保留 if __name__ 演示。"""
from engine_common import *
from delay_pool import *
from modbus_dispatch import *
from dhcp_client import *
from server import *

if __name__ == "__main__":
    # 测试代码
    import sys
    
    print("DHCP ModbusTCP从站测试程序")
    print("="*50)
    
    # 列出可用接口
    interfaces = list_network_interfaces()
    
    if not interfaces:
        print("未找到可用网络接口")
        sys.exit(1)
        
    # 选择接口
    iface_index = input(f"\n请选择网络接口编号 (0-{len(interfaces)-1}): ")
    try:
        selected_interface = interfaces[int(iface_index)]
    except:
        print("无效的选择")
        sys.exit(1)
        
    # 生成MAC地址（可选）
    use_custom_mac = input("是否使用自定义MAC地址? (y/n): ").lower()
    if use_custom_mac == 'y':
        mac_input = input("请输入MAC地址 (格式: 00:11:22:33:44:55): ")
        mac_address = mac_input
    else:
        mac_address = None
    
    # 设置设备名称
    use_custom_name = input("是否设置设备名称? (y/n): ").lower()
    device_name = None
    if use_custom_name == 'y':
        name_input = input("请输入设备名称（ASCII码，最长16字节）: ")
        if name_input.strip():
            if not name_input.isascii():
                print("错误：设备名称必须为ASCII字符")
                sys.exit(1)
            if len(name_input) > 16:
                print("错误：设备名称最长16字节")
                sys.exit(1)
            if not is_device_name_available(name_input):
                print(f"错误：设备名称 '{name_input}' 已被使用")
                sys.exit(1)
            device_name = name_input
            print(f"设备名称已设置: {device_name}")
        
    # 设置租约时间
    lease_time_input = input("请输入DHCP租约时间（秒，默认86400）: ")
    lease_time = int(lease_time_input) if lease_time_input else 86400
    
    # 设置端口
    port_input = input("请输入Modbus端口（默认502）: ")
    port = int(port_input) if port_input else 502
    
    print("\n正在启动DHCP ModbusTCP从站...")
    print(f"接口: {selected_interface}")
    print(f"MAC: {mac_address if mac_address else '自动生成'}")
    print(f"设备名称: {device_name if device_name else '未设置'}")
    print(f"租约时间: {lease_time}秒")
    print(f"端口: {port}")
    
    # 创建并启动服务器
    server = CDHCPModbusServer(selected_interface, mac_address, port, lease_time, device_name)
    server.start()
    
    print("\n服务器已启动，输入 'help' 查看可用命令，输入 'quit' 退出")
    
    # 命令循环
    while True:
        cmd = input("\n> ").strip().lower()
        
        if cmd == 'quit' or cmd == 'exit':
            server.stop()
            break
            
        elif cmd == 'help':
            print("可用命令:")
            print("  status       - 显示状态")
            print("  lease        - 设置租约时间")
            print("  timeout      - 设置Modbus响应超时")
            print("  sticky       - 设置粘包时间")
            print("  test         - 进行异常测试")
            print("  renew        - 手动续约IP")
            print("  release      - 释放IP")
            print("  list-names   - 列出所有已使用的设备名称")
            print("  check-name   - 检查设备名称是否可用")
            print("  export       - 导出设备信息为XML")
            print("  import       - 从XML导入设备配置")
            print("  help         - 显示帮助")
            print("  quit         - 退出")
            
        elif cmd == 'status':
            ip = server.get_ip()
            mac = server.get_mac()
            device_name = server.get_device_name()
            print(f"状态:")
            print(f"  IP: {ip if ip else '未获取'}")
            print(f"  MAC: {mac}")
            print(f"  设备名称: {device_name if device_name else '未设置'}")
            print(f"  租约时间: {server.get_lease_time()}秒")
            print(f"  Modbus服务器: {'运行中' if ip else '未运行'}")
                
        elif cmd == 'list-names':
            print("已使用的设备名称:")
            for name in list_device_names():
                print(f"  - {name}")
                
        elif cmd == 'check-name':
            name = input("请输入要检查的设备名称: ")
            if is_device_name_available(name):
                print(f"设备名称 '{name}' 可用")
            else:
                print(f"设备名称 '{name}' 已被使用")
                
        elif cmd == 'lease':
            new_lease = input("请输入新的租约时间（秒）: ")
            try:
                server.set_lease_time(int(new_lease))
                print("租约时间已更新")
            except ValueError:
                print("无效的数值")
                
        elif cmd == 'timeout':
            if not server.get_modbus_server():
                print("Modbus服务器未运行")
                continue
            timeout = input("请输入超时时间（秒）: ")
            try:
                server.set_timeout(float(timeout))
                print("超时时间已更新")
            except ValueError:
                print("无效的数值")
                
        elif cmd == 'sticky':
            if not server.get_modbus_server():
                print("Modbus服务器未运行")
                continue
            sticky = input("请输入粘包时间（秒）: ")
            try:
                server.set_timesticky(float(sticky))
                print("粘包时间已更新")
            except ValueError:
                print("无效的数值")
                
        elif cmd == 'renew':
            print("正在手动续约...")
            if server.dhcp_client.renew_lease():
                print("续约成功")
            else:
                print("续约失败")
                
        elif cmd == 'release':
            confirm = input("确定要释放IP吗? (y/n): ").lower()
            if confirm == 'y':
                server.dhcp_client.release_ip()
                
        elif cmd == 'test':
            print("异常测试选项:")
            print("  1. 模拟IP丢失（释放IP后不请求）")
            print("  2. 模拟DHCP续约失败")
            print("  3. 设置极短租约时间")
            test_choice = input("请选择测试类型 (1-3): ")
            
            if test_choice == '1':
                print("模拟IP丢失...")
                server.dhcp_client.release_ip()
                
            elif test_choice == '2':
                print("设置极短租约时间（1秒）...")
                server.set_lease_time(1)
                print("租约将很快过期，请观察续约行为")
                
            elif test_choice == '3':
                print("设置极短租约时间（1秒）...")
                server.set_lease_time(1)
                
        elif cmd == 'export':
            filepath = input("请输入导出文件路径 (例如: device_info.xml): ")
            if not filepath:
                filepath = f"device_{server.device_name if server.device_name else 'unknown'}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"
            if server.export_to_xml(filepath):
                print("导出成功")
            else:
                print("导出失败")
                
        elif cmd == 'import':
            filepath = input("请输入XML文件路径: ")
            if not filepath:
                print("请提供有效的文件路径")
                continue
            import os
            if not os.path.exists(filepath):
                print(f"文件不存在: {filepath}")
                continue
            config = CDHCPModbusServer.import_from_xml(filepath)
            if config:
                apply = input("是否应用配置到设备? (y/n): ").lower()
                if apply == 'y':
                    if server.apply_xml_config(config):
                        print("配置应用成功")
                    else:
                        print("配置应用失败")
                        
        else:
            print("未知命令，输入 'help' 查看帮助")
    
    print("程序已退出")
