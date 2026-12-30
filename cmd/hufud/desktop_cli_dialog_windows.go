//go:build windows && !nogui

// Desktop CLI picker dialog prompts for and validates the local hufu executable path.
package main

import "github.com/wailsapp/wails/v3/pkg/application"

// promptForCLI shows a file dialog and returns the validated selection. An
// operator cancel is reported as a message rather than an error, because
// cancelling is a normal choice and not a failure worth logging.
func promptForCLI() (string, string) {
	app := application.Get()
	if app == nil || app.Dialog == nil {
		return "", "当前环境无法打开文件对话框"
	}
	dialog := app.Dialog.OpenFile().
		SetTitle("选择 hufu 命令行工具").
		CanChooseFiles(true).
		CanChooseDirectories(false).
		AddFilter("可执行文件", "*"+candidateCLIName())
	path, err := dialog.PromptForSingleSelection()
	if err != nil {
		return "", "文件对话框不可用：" + err.Error()
	}
	if path == "" {
		return "", "已取消选择"
	}
	if err := validateCLIPath(path); err != nil {
		return "", "所选文件不可用：" + err.Error()
	}
	return path, ""
}
