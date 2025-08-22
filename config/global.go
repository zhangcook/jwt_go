package config

import "errors"

var (
	TokenMalformed   = errors.New("验证错误格式不当")
	TokenExpired     = errors.New("令牌已过期")
	TokenNotValidYet = errors.New("令牌无效")
	TokenInvalid     = errors.New("令牌无效")
)
