import { useFetcher, useRouteLoaderData } from 'react-router-dom';
import { Dropdown, DropdownItem, DropdownSubMenu, Separator } from 'ui-components';

import { DFLink } from '@/components/DFLink';
import { CaretDown } from '@/components/icons/common/CaretDown';
import { UserLine } from '@/components/icons/common/UserLine';
import { Mode, useTheme } from '@/theme/ThemeContext';

// BrandLogo — Kyro9 shield + K glyph (white-label brand mark).
const BrandLogo = ({ mode }: { mode: Mode }) => {
  const color = mode === 'light' ? '#006FE6' : '#2742e7';
  return (
    <svg
      width="100%"
      height="100%"
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <path
        d="M16 2.5l11.5 4v7.6c0 7.2-4.8 12.8-11.5 15.9C9.3 26.9 4.5 21.3 4.5 14.1V6.5z"
        fill="none"
        stroke={color}
        strokeWidth="1.8"
      />
      <path
        d="M11 11h2.4v3.3L16.6 11h2.9l-3.6 4 3.8 5h-3l-2.4-3.4-.9 1v2.4H11z"
        fill={color}
      />
    </svg>
  );
};

export const OnboardAppHeader = () => {
  const fetcher = useFetcher();
  const { setMode, userSelectedMode, mode } = useTheme();
  const { email } = (useRouteLoaderData('onboard') as { email: string }) ?? {
    email: '',
  };
  const logout = () => {
    fetcher.submit(null, {
      method: 'post',
      action: '/data-component/auth/logout',
    });
  };

  return (
    <div className="bg-bg-left-nav border-b border-bg-top-header shadow-[0px_0px_2px_-2px_rgba(0,0,0,0.05),0px_2px_2px_-1px_rgba(0,0,0,0.10)] isolate h-[54px] fixed top-0 w-full">
      <div className="h-full flex items-center mx-16">
        <div className="mr-auto flex items-center">
          <span className="h-9 w-9 mr-3">
            <BrandLogo mode={mode} />
          </span>
          <span className="dark:text-text-text-and-icon text-text-text-inverse text-[18px] leading-9 font-semibold tracking-tight">
            Kyro9
          </span>
          <DFLink
            unstyled
            className="ml-8 text-[#489cff] hover:underline text-p3"
            to="/dashboard"
          >
            Go to main dashboard
          </DFLink>
        </div>
        <div className="flex items-center gap-4">
          <Dropdown
            triggerAsChild
            align="end"
            loop
            content={
              <>
                <DropdownSubMenu
                  triggerAsChild
                  content={
                    <>
                      <DropdownItem
                        selected={!userSelectedMode}
                        onSelect={() => {
                          setMode(undefined);
                        }}
                      >
                        System
                      </DropdownItem>
                      <DropdownItem
                        selected={userSelectedMode === 'light'}
                        onSelect={() => {
                          setMode('light');
                        }}
                      >
                        Light
                      </DropdownItem>
                      <DropdownItem
                        selected={userSelectedMode === 'dark'}
                        onSelect={() => {
                          setMode('dark');
                        }}
                      >
                        Dark
                      </DropdownItem>
                    </>
                  }
                >
                  Theme
                </DropdownSubMenu>
                <DropdownItem onClick={logout}>Logout</DropdownItem>
              </>
            }
          >
            <button
              className="dark:text-text-text-and-icon text-bg-grid-border flex gap-[6px] items-center text-p1a"
              data-testid="buttonLoginUserDropdownId"
            >
              <div className="h-[18px] w-[18px]">
                <UserLine />
              </div>
              <div>{email}</div>
              <div className="h-3 w-3">
                <CaretDown />
              </div>
            </button>
          </Dropdown>
        </div>
      </div>
      <Separator />
    </div>
  );
};
