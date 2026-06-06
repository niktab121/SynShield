// Gestion du thème
function setTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    if (theme === 'dark') {
        document.documentElement.classList.add('dark');
    } else {
        document.documentElement.classList.remove('dark');
    }
    localStorage.setItem('theme', theme);
    
    // Update radio buttons if they exist on the page
    const darkRadio = document.getElementById('themeDark');
    const lightRadio = document.getElementById('themeLight');
    if (darkRadio && lightRadio) {
        if (theme === 'dark') darkRadio.checked = true;
        else lightRadio.checked = true;
    }
}

// Charger le thème au démarrage
(function initTheme() {
    const savedTheme = localStorage.getItem('theme') || 'dark';
    setTheme(savedTheme);
})();

console.log("SIEM Dashboard Loaded with Theme Support");
