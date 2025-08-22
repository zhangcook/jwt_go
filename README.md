# JWT_GO 用户身份信息鉴权

## 使用方法:

* 导入 `github.com/zhangcook/jwt_go`包

## 介绍：

* 该包用于RBAC权限校验将用户权限存储jwt
* 封装了gin 的中间件鉴权 
* NewAuthenticationInformation实例化jwt
* CreateToken生成Token
* ParseToken解析Token
* UpdateToken更新Token