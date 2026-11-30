# t23: 512 档启动器
$Exe = 'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust\target\release\cm941-engine.exe'
$ArgsString = 'serve --native --nic "Intel(R) Ethernet Controller I226-V" --mac 58:47:CA:7D:43:67 --devices 512 --rate 150'
& 'C:\M_Date\ForWork\Consen\Gateway\cm941\embededsoftware\code\CM941Sim\rust\scripts\run_guarded.ps1' -Exe $Exe -ArgsString $ArgsString
