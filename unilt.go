package jwt_go

import (
	"github.com/dgrijalva/jwt-go"
	"github.com/zhangcook/jwt_go/config"
	"time"
)

// AuthenticationInformation 定义存储用户鉴权信息结构体
type AuthenticationInformation struct {
	UserId                uint
	PermissionInformation []interface{}
	jwt.StandardClaims
}

// JWT 定义token实例
type JWT struct {
	SigningKey []byte
}

// NewAuthenticationInformation 实例化一个鉴权信息结构体
func NewAuthenticationInformation(jwtKey string) *JWT {
	if len(jwtKey) == 0 {
		panic("jwtKey密钥不能空")
	}
	return &JWT{
		[]byte(jwtKey),
	}
}

// CreateToken 生成Token
func (j *JWT) CreateToken(authenticationInformation AuthenticationInformation) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, authenticationInformation)
	return token.SignedString(j.SigningKey)
}

// ParseToken 解析Token
func (j *JWT) ParseToken(tokens string) (*AuthenticationInformation, error) {
	token, err := jwt.ParseWithClaims(tokens, &AuthenticationInformation{}, func(token *jwt.Token) (i interface{}, e error) {
		return j.SigningKey, nil
	})
	// 判断token 解析失败是什么错误
	if err != nil {
		if ve, ok := err.(*jwt.ValidationError); ok {
			if ve.Errors&jwt.ValidationErrorMalformed != 0 {
				// 令牌格式不正确
				return nil, config.TokenMalformed
			} else if ve.Errors&jwt.ValidationErrorExpired != 0 {
				// 令牌过期
				return nil, config.TokenExpired
			} else if ve.Errors&jwt.ValidationErrorNotValidYet != 0 {
				// 令牌无效
				return nil, config.TokenNotValidYet
			} else {
				//令牌无效
				return nil, config.TokenInvalid
			}
		}
	}
	if token != nil {
		if claims, ok := token.Claims.(*AuthenticationInformation); ok && token.Valid {
			return claims, nil
		}
		return nil, config.TokenInvalid

	} else {
		return nil, config.TokenInvalid

	}
}

// UpdateToken 更新token
func (j *JWT) UpdateToken(tokenString string) (string, error) {
	jwt.TimeFunc = func() time.Time {
		return time.Unix(0, 0)
	}
	// 调用解析token方法
	token, err := jwt.ParseWithClaims(tokenString, &AuthenticationInformation{}, func(token *jwt.Token) (interface{}, error) {
		return j.SigningKey, nil
	})
	if err != nil {
		return "", err
	}

	if claims, ok := token.Claims.(*AuthenticationInformation); ok && token.Valid {
		jwt.TimeFunc = time.Now
		claims.StandardClaims.ExpiresAt = time.Now().Add(1 * time.Hour).Unix()
		// 再次创建token
		return j.CreateToken(*claims)
	}
	return "", config.TokenInvalid
}
