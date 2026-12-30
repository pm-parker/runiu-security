// 静态依赖先于入口正文执行，因此先加载演示环境，再加载应用。
import './environment.js'
import '../src/main.js'
