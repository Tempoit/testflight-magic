// 只保存当前输入框的失焦动作；焦点样式仍由输入框自己持有，不通知表单或列表。
export const createLoginFocus = () => {
  let current: (() => void) | undefined
  return {
    activate: (blur: () => void): void => { current = blur },
    release: (blur: () => void): void => { if (current === blur) current = undefined },
    blur: (): boolean => {
      const action = current
      current = undefined
      action?.()
      // 密码管理器填充时输入框可能已先失焦并释放登记，但系统键盘仍在；
      // 无论是否有登记的失焦动作，都要真正收起键盘。
      Keyboard.hide()
      return true
    },
  }
}
export type LoginFocus = ReturnType<typeof createLoginFocus>
