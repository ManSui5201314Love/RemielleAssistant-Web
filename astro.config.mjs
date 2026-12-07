import { defineConfig } from 'astro/config';
import react from '@astrojs/react';
import starlight from '@astrojs/starlight';
import sitemap from '@astrojs/sitemap';
import tailwindcss from '@tailwindcss/vite';
export default defineConfig({
  site:'https://remielleassistant.site',
  output:'static',
  trailingSlash:'always',
  devToolbar:{enabled:false},
  integrations:[
    react(), sitemap(),
    starlight({
      title:'蕾米埃尔 · 使用文档',
      defaultLocale:'root',
      locales:{root:{label:'简体中文',lang:'zh-CN'}},
      social:[{icon:'github',label:'GitHub',href:'https://github.com/ManSui5201314Love/RemielleAssistant'}],
      customCss:['./src/styles/docs.css'],
      sidebar:[
        {label:'开始使用',items:[{label:'文档首页',slug:'docs'},{label:'下载与安装',slug:'docs/getting-started'}]},
        {label:'和蕾米埃尔一起',items:[{label:'AI 对话',slug:'docs/ai'},{label:'任务与定时计划',slug:'docs/automation'},{label:'米游社与游戏档案',slug:'docs/account'}]},
        {label:'遇到问题',items:[{label:'常见问题与排查',slug:'docs/troubleshooting'}]},
        {label:'返回官网',link:'/'}
      ]
    })
  ],
  vite:{plugins:[tailwindcss()]},
  server:{host:'127.0.0.1',port:4321}
});

