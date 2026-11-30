# -*- coding: utf-8 -*-
"""
将Markdown文档转换为HTML格式，保留目录索引跳转功能
"""

import os
import sys
import markdown
from pathlib import Path

def convert_md_to_html(md_file_path, output_dir=None):
    """
    将Markdown文件转换为HTML文件

    Args:
        md_file_path: Markdown文件路径
        output_dir: 输出目录，默认为与md文件同目录
    """
    md_path = Path(md_file_path)

    if not md_path.exists():
        print(f"错误：文件不存在 {md_file_path}")
        return False

    # 读取Markdown内容
    try:
        with open(md_path, 'r', encoding='utf-8') as f:
            md_text = f.read()
    except Exception as e:
        print(f"[错误] 读取文件失败 - {e}")
        return False

    # 转换为HTML
    try:
        html_text = markdown.markdown(
            md_text,
            extensions=[
                'toc',           # 目录
                'tables',        # 表格
                'fenced_code',   # 代码块
                'nl2br',         # 换行
                'sane_lists',    # 列表
            ],
            extension_configs={
                'toc': {
                    'anchorlink': True,
                    'permalink': False,
                    'toc_depth': 3,
                }
            }
        )
    except Exception as e:
        print(f"错误：Markdown转换失败 - {e}")
        return False

    # 提取目录
    toc_html = ''
    if '<div class="toc">' in html_text:
        toc_start = html_text.find('<div class="toc">')
        toc_end = html_text.find('</div>', toc_start) + 6
        toc_html = html_text[toc_start:toc_end]
        # 从内容中移除目录（避免重复）
        html_text = html_text[:toc_start] + html_text[toc_end:]

    # 提取标题
    title = md_path.stem

    # 构建完整HTML
    html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: "Microsoft YaHei", Arial, sans-serif;
            line-height: 1.8;
            color: #333;
            background-color: #f9f9f9;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: white;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}

        h1, h2, h3, h4 {{
            color: #2c3e50;
            margin-top: 30px;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 2px solid #3498db;
        }}

        h1 {{
            font-size: 2.5em;
            color: #2980b9;
            text-align: center;
            border-bottom: 3px solid #2980b9;
        }}

        h2 {{
            font-size: 1.8em;
        }}

        h3 {{
            font-size: 1.4em;
            border-bottom: 1px solid #bdc3c7;
        }}

        p {{
            margin: 15px 0;
            text-indent: 2em;
        }}

        ul, ol {{
            margin: 15px 0 15px 30px;
        }}

        li {{
            margin: 5px 0;
        }}

        /* 目录样式 */
        .toc-container {{
            background-color: #ecf0f1;
            border-left: 5px solid #3498db;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
        }}

        .toc-container h2 {{
            color: #2c3e50;
            font-size: 1.5em;
            border-bottom: none;
            margin-top: 0;
        }}

        .toc ul {{
            list-style-type: none;
            padding-left: 0;
        }}

        .toc li {{
            margin: 8px 0;
            padding-left: 10px;
        }}

        .toc a {{
            color: #2980b9;
            text-decoration: none;
            font-weight: 500;
        }}

        .toc a:hover {{
            color: #e74c3c;
            text-decoration: underline;
        }}

        .toc ul ul {{
            padding-left: 25px;
        }}

        /* 代码块样式 */
        code {{
            background-color: #f4f4f4;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: "Courier New", monospace;
            font-size: 0.9em;
        }}

        pre {{
            background-color: #2c3e50;
            color: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            margin: 15px 0;
        }}

        pre code {{
            background-color: transparent;
            color: inherit;
            padding: 0;
        }}

        /* 表格样式 */
        table {{
            border-collapse: collapse;
            width: 100%;
            margin: 20px 0;
            box-shadow: 0 1px 3px rgba(0,0,0,0.2);
        }}

        th, td {{
            border: 1px solid #bdc3c7;
            padding: 12px;
            text-align: left;
            text-indent: 0;
        }}

        th {{
            background-color: #3498db;
            color: white;
            font-weight: bold;
        }}

        tr:nth-child(even) {{
            background-color: #ecf0f1;
        }}

        tr:hover {{
            background-color: #d5dbdb;
        }}

        /* 强调样式 */
        strong {{
            color: #e74c3c;
            font-weight: bold;
        }}

        em {{
            font-style: italic;
            color: #8e44ad;
        }}

        /* 锚点偏移，防止被导航栏遮挡 */
        [id] {{
            scroll-margin-top: 20px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>{title}</h1>

        <!-- 目录 -->
        {f'<div class="toc-container"><div class="toc">{toc_html}</div></div>' if toc_html else ''}

        <!-- 主要内容 -->
        <div class="content">
            {html_text}
        </div>
    </div>
</body>
</html>
"""

    # 确定输出路径
    if output_dir is None:
        output_dir = md_path.parent
    else:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / f"{md_path.stem}.html"

    # 写入HTML文件
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        print(f"[成功] {output_file}")
        return True
    except Exception as e:
        print(f"[错误] 写入HTML文件失败 - {e}")
        return False

def main():
    """主函数：转换所有Markdown文件"""
    # 源码按 src/scripts/docs/tests 分组后，Markdown 都在 ROOT/docs 下，
    # 生成的 HTML 也写回 docs/（手册 HTML 由 spec 打进包内供"帮助"菜单打开）
    script_dir = Path(__file__).resolve().parent
    current_dir = script_dir.parent / "docs"
    if not current_dir.is_dir():
        print(f"未找到文档目录: {current_dir}")
        return

    print("=" * 60)
    print("开始转换Markdown文件为HTML格式")
    print("=" * 60)

    # 查找所有Markdown文件
    md_files = sorted(current_dir.glob("*.md"))

    if not md_files:
        print("未找到Markdown文件")
        return

    print(f"找到 {len(md_files)} 个Markdown文件\n")

    # 转换每个文件
    success_count = 0
    for md_file in md_files:
        print(f"正在转换：{md_file.name}")
        if convert_md_to_html(md_file):
            success_count += 1
        print()

    print("=" * 60)
    print(f"转换完成：成功 {success_count}/{len(md_files)}")
    print("=" * 60)

if __name__ == "__main__":
    main()
