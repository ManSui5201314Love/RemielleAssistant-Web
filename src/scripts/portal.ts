const reducedMotion=matchMedia('(prefers-reduced-motion: reduce)');
const ease='cubic-bezier(.2,.75,.25,1)';
const reveals=[...document.querySelectorAll<HTMLElement>('[data-reveal]')];
let revealObserver:IntersectionObserver|undefined;
if(!reducedMotion.matches&&'IntersectionObserver' in window){
  revealObserver=new IntersectionObserver(entries=>entries.forEach(entry=>{
    if(entry.isIntersecting){entry.target.classList.add('is-visible');revealObserver?.unobserve(entry.target);}
  }),{threshold:.08,rootMargin:'0px 0px 25px 0px'});
  reveals.forEach(el=>{el.classList.add('reveal-ready');revealObserver?.observe(el);});
}
const gallery=document.querySelector<HTMLElement>('[data-portal-gallery]');
const controls=[...document.querySelectorAll<HTMLButtonElement>('[data-portal-view]')];
const panels=[...document.querySelectorAll<HTMLElement>('[data-portal-panel]')];
let selectionRevision=0;
async function selectView(button:HTMLButtonElement){
  const revision=++selectionRevision;
  const target=panels.find(panel=>panel.dataset.portalPanel===button.dataset.portalView);
  if(!target||button.getAttribute('aria-pressed')==='true')return;
  const images=[...target.querySelectorAll<HTMLImageElement>('img')];
  images.forEach(img=>{img.loading='eager';});
  await Promise.all(images.map(img=>img.decode().catch(()=>undefined)));
  if(revision!==selectionRevision)return;
  controls.forEach(control=>control.setAttribute('aria-pressed',String(control===button)));
  panels.forEach(panel=>{panel.getAnimations().forEach(animation=>animation.cancel());panel.hidden=panel!==target;});
  const caption=gallery?.querySelector<HTMLElement>('[data-portal-caption]');
  if(caption)caption.textContent=button.textContent;
  if(!reducedMotion.matches)target.animate([{opacity:0,transform:'translateY(9px)'},{opacity:1,transform:'translateY(0)'}],{duration:360,easing:ease});
}
controls.forEach(button=>button.addEventListener('click',()=>void selectView(button)));
gallery?.querySelector('.portal-preview-controls')?.addEventListener('keydown',event=>{
  const keyEvent=event as KeyboardEvent;
  const current=controls.indexOf(document.activeElement as HTMLButtonElement);
  if(current<0)return;
  let next=current;
  if(keyEvent.key==='ArrowRight')next=(current+1)%controls.length;
  else if(keyEvent.key==='ArrowLeft')next=(current+controls.length-1)%controls.length;
  else if(keyEvent.key==='Home')next=0;
  else if(keyEvent.key==='End')next=controls.length-1;
  else return;
  keyEvent.preventDefault();controls[next].focus();void selectView(controls[next]);
});
const lightbox=document.querySelector<HTMLDialogElement>('#product-lightbox');
const lightboxImage=lightbox?.querySelector<HTMLImageElement>('img');
document.querySelectorAll<HTMLButtonElement>('[data-expand]').forEach(button=>button.addEventListener('click',()=>{
  const image=[...(button.closest('figure')?.querySelectorAll<HTMLImageElement>('img')??[])].find(img=>getComputedStyle(img).display!=='none'&&img.getClientRects().length>0);
  if(!lightbox||!lightboxImage||!image)return;
  lightboxImage.src=image.currentSrc||image.src;lightboxImage.alt=image.alt;
  lightbox.showModal();
  if(!reducedMotion.matches)lightbox.animate([{opacity:0,transform:'scale(.965)'},{opacity:1,transform:'scale(1)'}],{duration:300,easing:ease});
}));
lightbox?.querySelector('button')?.addEventListener('click',()=>lightbox.close());
lightbox?.addEventListener('click',event=>{
  if(event.target!==lightbox)return;
  const rect=lightbox.getBoundingClientRect();
  if(event.clientX<rect.left||event.clientX>rect.right||event.clientY<rect.top||event.clientY>rect.bottom)lightbox.close();
});
const hero=document.querySelector<HTMLElement>('[data-portal-hero]');
const surface=document.querySelector<HTMLElement>('[data-portal-surface]');
const backToTop=document.querySelector<HTMLElement>('[data-back-to-top]');
const sectionLinks=[...document.querySelectorAll<HTMLAnchorElement>('[data-section-link]')];
const sectionIds=[...new Set(sectionLinks.map(link=>link.dataset.sectionLink!))];
const sections=sectionIds.map(id=>document.getElementById(id)).filter((section):section is HTMLElement=>!!section);
let scrollPending=false;
function updateScroll(){
  scrollPending=false;
  if(backToTop)backToTop.hidden=scrollY<700;
  if(surface&&hero){
    const progress=reducedMotion.matches?0:Math.max(0,Math.min(1,-hero.getBoundingClientRect().top/Math.max(1,hero.offsetHeight)));
    surface.style.setProperty('--portal-progress',String(progress));
  }
  let active='';
  for(const section of sections){
    const rect=section.getBoundingClientRect();
    if(rect.top<=innerHeight*.4&&rect.bottom>80)active=section.id;
  }
  sectionLinks.forEach(link=>{
    if(link.dataset.sectionLink===active)link.setAttribute('aria-current','location');
    else link.removeAttribute('aria-current');
  });
}
function queueScroll(){if(!scrollPending){scrollPending=true;requestAnimationFrame(updateScroll);}}
addEventListener('scroll',queueScroll,{passive:true});
addEventListener('resize',queueScroll);
queueScroll();
reducedMotion.addEventListener('change',()=>{
  if(reducedMotion.matches){
    revealObserver?.disconnect();reveals.forEach(el=>el.classList.add('is-visible'));
    for(const element of document.querySelectorAll<HTMLElement>('.portal-preview-panel,.image-lightbox'))element.getAnimations().forEach(animation=>animation.cancel());
  }
  queueScroll();
});

