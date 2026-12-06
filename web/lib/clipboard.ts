// 复制文本到剪贴板。
//
// 浏览器只在「安全上下文」（HTTPS 或 localhost）里提供 navigator.clipboard；
// 通过内网 IP 以 HTTP 访问时它根本不存在或直接抛错，页面上的复制按钮会全部失效。
// 因此这里做两层：优先用异步 Clipboard API，失败时退回到 execCommand("copy")，
// 两条路都失败才由调用方提示用户手动选择文本。

/**
 * 复制文本到剪贴板。
 *
 * @returns 复制成功返回 true；两条路径都失败返回 false。
 */
export async function copyText(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 非安全上下文或权限被拒：继续走兜底路径。
    }
  }
  return legacyCopy(text);
}

/**
 * 兜底复制：用隐藏 textarea 选中文本后执行 execCommand("copy")。
 *
 * 老接口在 HTTP 页面里依然可用，且能配合用户点击的手势执行。
 */
function legacyCopy(text: string): boolean {
  if (typeof document === "undefined" || !document.body) return false;

  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.top = "0";
  area.style.left = "-9999px";
  area.style.opacity = "0";
  document.body.appendChild(area);

  // 记下当前选区，复制完还原，避免打断用户正在进行的选中操作。
  const selection = document.getSelection();
  const previous =
    selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

  let ok = false;
  try {
    area.focus();
    area.select();
    area.setSelectionRange(0, area.value.length);
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    area.remove();
    if (previous && selection) {
      selection.removeAllRanges();
      selection.addRange(previous);
    }
  }
  return ok;
}
